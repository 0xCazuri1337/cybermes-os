<!-- GENERATED from db/wks.db — do not edit -->
# Server-Side Template Injection

> surface: `web` · CWE: CWE-1336 · OWASP: A03:2021
> maturity: **mature** — 32 items, 32 supported, 11 FP rules, 1 chains

Untrusted input is compiled by the template engine rather than treated as data, so the engine's expression language executes.

**Aliases:** ssti, server side template injection, template injection, jinja2 ssti, twig template injection

## Prerequisite

- **Thymeleaf SpEL injection needs request data to reach the expression engine or a dynamically built view name, not merely the data model.**  
  `high_confidence` · score 0.954 · disproved by: Sending arithmetic or expression metacharacters through the parameter and getting the input back as inert data (no evaluation, no error, no type coercion) shows the value never reaches the expression engine.
  sources: <https://snyk.io/blog/thymeleaf-injection/> · <https://www.nccgroup.com/research/technical-advisory-pulse-connect-secure-rce-via-template-injection-cve-2020-8243/>

## Signal

- **An ordinary profile field such as a name parameter is the signal worth chasing, not an exotic input: any value that the server-side template engine renders back is a candidate injection point because the engine will interpret whatever the user put there.**  
  `high_confidence` · score 0.8355 · disproved by: A name parameter whose template metacharacters are stripped or escaped before rendering and come back as literal text, refutes it as an injection point.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssti-server-side-template-injection/README.md>

## Technique

- **Blind SSTI can be extracted without any computed value in the response by forcing a runtime type/name error whose message incorporates the secret (e.g. concatenating a secret variable with an incompatible type), or by boolean error-based differentials — techniques published in 2025 and integrated into SSTImap, rated a top PortSwigger web-hacking technique of 2025.**  
  `high_confidence` · score 0.8635 · disproved by: ** If deliberately error-triggering expressions (valid syntax, invalid type operation on the target variable) return a generic identical error with no secret-derived text and no boolean error differential versus a control variable, error-based extraction is not available on that engine/configuration.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection> · <https://github.com/vladko312/Research_Successful_Errors> · <https://kitploit.com/en/tools/github/vladko312/research_successful_errors>
- **A template sandbox that pre-checks a dangerous keyword followed by a single space is bypassed by sending a tab in place of that space.**  
  `high_confidence` · score 0.844 · disproved by: If the tab variant is rejected by the same pre-check as the space variant, or is rejected by the downstream type blocklist, the filter is not the weak separator described here.
  sources: <https://snyk.io/blog/thymeleaf-injection/> · <https://www.nccgroup.com/research/technical-advisory-pulse-connect-secure-rce-via-template-injection-cve-2020-8243/>
- **Server-side template injection is proven by sending an arithmetic expression such as {{7*7}}; evaluating to 49 shows the template engine evaluated attacker input.**  
  `high_confidence` · score 0.843 · disproved by: Refuted when the expression is returned verbatim as literal text rather than evaluated, which shows the input is not reaching a template engine.
  sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://raw.githubusercontent.com/Ch4os1/WriteUps-HTB/main/Medium/Unix/Gobox/writeup.md> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/31d.%20Server-side%20Attacks/Server-side%20Attacks.md>
- **Client-side template injection executes when the framework scans rendered content for template expressions and evaluates any it finds.**  
  `high_confidence` · score 0.82 · disproved by: This is wrong if user input never reaches a template render path, if the framework escapes the value before interpolation, or if the value is inserted as a plain data attribute the engine never evaluates.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection>
- **A Twig sanitiser that strips dangerous directives with a single-pass regex can be bypassed by nesting `evaluate_twig()` calls so the inner directive is only revealed after the outer one is evaluated (Grav CMS CVE-2024-28116 sandbox bypass; CVE-2025-66294 regex bypass).**  
  `high_confidence` · score 0.8085 · disproved by: ** If a nested `evaluate_twig()` payload is rejected or rendered as literal text with no evaluation of the inner directive, while a direct directive is also blocked, the sanitiser is not single-pass vulnerable on that version.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection> · <https://github.com/dmbs335/the-map/blob/main/01-injection/ssti.md>
- **Engine-specific 2024-2025 escapes — Twig sandbox bypass via runtime config modification whitelisting `system()` (CVE-2024-28116), FreeMarker template injection (CVE-2024-41667, OpenAM), and EJS `outputFunctionName` injection via prototype pollution (CVE-2024-33883) — each reach RCE through a different engine primitive than Jinja/Thymeleaf sandbox traversal.**  
  `high_confidence` · score 0.7785 · disproved by: ** If the engine-specific primitive (e.g. Twig `system` call, FreeMarker `?api`/`new()` built-in, EJS `outputFunctionName` override) renders as literal text or is rejected while a generic `{{7*7}}` arithmetic probe evaluates, that engine-specific escape is not present on the target.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Template_Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/server-side-template-injection> · <https://github.com/dmbs335/the-map/blob/main/01-injection/ssti.md>
- **If an attacker can influence input into a template before it is processed, then the attacker can invoke arbitrary expressions, i.e. perform injection attacks.**  
  `high_confidence` · score 0.778 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If an attacker can influence input into a template before it is processed, then ”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **Template engines can be used on the server or client, so both "sides" could be affected by injection.**  
  `high_confidence` · score 0.778 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Template engines can be used on the server or client, so both "sides" could be a”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **The programmer might not use engine's built-in sandboxes or other capabilities to escape or otherwise prevent template injection from untrusted input.**  
  `high_confidence` · score 0.778 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The programmer might not use engine's built-in sandboxes or other capabilities t”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **For example, in some template languages, an attacker could inject the expression "{{7*7}}" and determine if the output returns "49" instead.**  
  `high_confidence` · score 0.778 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, in some template languages, an attacker could inject the expression”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>

## Test

- **To decide this case, observe: Mechanism: The convincing validation pair sends a template expression whose result is a computed value, and the finding stands only when that computed value appears in the response, because a reflected expression could be produced by any endpoint that echoes input.**  
  `high_confidence` · score 0.9365 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssti.validation.prove_evaluation_with_arithmetic_that_the_response_could_not_have_produced) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
- **A server-side template injection is proven when a mathematical expression in a parameter is evaluated by the template engine and the computed result appears in the response.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the expression appears verbatim in the response and no computed result is returned, so the parameter is passed as data rather than evaluated as template syntax The distinguishing check is the presence of the computed numeric result in the probe response versus the verbatim expression in the baseline response If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **To decide this case, observe: Discard the SSTI report when the only signal is a bare DNS resolution for your OAST domain, because recursive resolvers, prefetchers, mail scanners, and your own tooling generate ordinary lookups that land on the same listener.**  
  `high_confidence` · score 0.879 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssti.fprule.generic_oob_dns_callback_is_not_evidence) states the full boundary.
  sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>
- **The same template payloads used to prove server-side template injection are the right probe for the client-side case, because the client interpreter also expects a template and executes whatever it is handed; a field that renders template syntax as literal text is a clean negative.**  
  `high_confidence` · score 0.863 · disproved by: Template payloads that render as inert literal text in the client interpreter, or a server-side payload whose result differs from the client-side one on identical input, refutes the equivalence.
  sources: <https://snyk.io/blog/thymeleaf-injection/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/client-side-template-injection-csti.md>
- **The whole defence for server-side template injection sits at one boundary, the insertion of user input into the template, so that is the only place worth verifying rather than trusting escaping applied somewhere else in the flow.**  
  `high_confidence` · score 0.8355 · disproved by: Template syntax surviving insertion into the template and being evaluated by the engine refutes sanitization and validation happening at that insertion point.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssti-server-side-template-injection/README.md>

## Validation

- **The convincing validation pair sends a template expression whose result is a computed value, and the finding stands only when that computed value appears in the response, because a reflected expression could be produced by any endpoint that echoes input.**  
  `high_confidence` · score 0.9365 · disproved by: If the response shows the expression text unchanged or a fixed error mentioning the marker without evaluating it, the proof fails; the pair is convincing only when the returned value is something the server could not have known to echo literally, which is what distinguishes evaluation from reflection.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
- **A server-side template injection is supported when fuzzing a parameter with template syntax characters raises an application exception, showing the input reaches the template engine as syntax.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the syntax fuzzing produces the same response as the baseline with no exception, so the parameter does not reach the template engine as syntax The distinguishing check is the response status and error content for the syntax-fuzzed parameter versus the baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>

## Fp Rule

- **A template expression like {{7*7}} echoed back literally in the response is a false SSTI; the report needs the value 49 to appear where the expression was.**  
  `high_confidence` · score 0.945 · disproved by: If the literal echo only appears in a field the application later renders client-side through a JavaScript template engine, the server did not evaluate it and the report belongs to the client-side class, not to server-side template injection.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>
- **A DNS callback received after an SSTI payload is not proof of server-side template evaluation unless the callback type is one your payload alone could have triggered.**  
  `high_confidence` · score 0.915 · disproved by: If a plain baseline request with no template payload produces the same callback type and rate against your listener, the listener is the signal and not the target, so the SSTI claim has no surviving evidence.
  sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://blog.qualys.com/vulnerabilities-threat-research/2016/08/31/thwarting-sql-injection-defense-in-depth> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>
- **A sandboxed template environment is not a security proof, since the documentation states the sandbox alone is not a solution for perfect security and that resource-exhaustion and side-effecting objects remain outside what it prevents.**  
  `high_confidence` · score 0.8905 · disproved by: It IS effective for the specific primitive it blocks when attribute and method access are genuinely intercepted, which is why a private-attribute probe is rejected; it is NOT sufficient on its own when the attacker reaches resource exhaustion, a passed-in object with side effects, or an output context the template does not understand, and the report must name which of those was actually shown.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/api.html>
- **A template injection finding is only proved when the response shows the engine evaluating template syntax, not when it shows the payload reflected literally, because a reflection result is explained by ordinary output encoding and proves nothing about the engine.**  
  `high_confidence` · score 0.8905 · disproved by: It IS template injection when a sentinel expression is computed and the computed result appears in the response rather than the expression text; it is NOT when the response contains the payload unchanged, in which case the correct finding is reflected content or XSS at most, and the SSTI claim must be withdrawn.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>
- **A template engine error message that names the injected payload does not prove the payload was evaluated; a compiler or render error can equally be triggered by malformed template syntax, so error text alone is ambiguous evidence.**  
  `high_confidence` · score 0.8905 · disproved by: It becomes proof when the error is specific to evaluation rather than to parsing, for example a division or type error raised by a syntactically valid expression, which shows the engine executed past parsing; a generic parse error on malformed braces indicates only that the string reached the parser, which is weaker but still real evidence that the template boundary was crossed.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>

## Evidence

- **Client-side template injection in an AngularJS page executes when the framework's expression evaluator parses the attacker's text, so an injected expression that overwrites String.prototype.charAt defeats the sandbox's own identifier check and hands $eval straight to the attacker.**  
  `high_confidence` · score 0.905 · disproved by: The claim is wrong on AngularJS 1.6 and later, where the sandbox was removed entirely because it was never a real security boundary, so the charAt overwrite is unnecessary but the payload still works - which does not make the claim false, it makes it outdated as a description of necessity. It is genuinely wrong if the application never passes untrusted data into an AngularJS template expression or filter, because then no evaluation happens at all and the payload is inert text. It is also wrong if a CSP is enforced in a mode that blocks inline script and the expression cannot reach a DOM event AngularJS itself defines, since the CSP path then refuses the execution.
  sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection>
- **A convincing observation for this class is: The finding survives only when the callback is a record type your template expression would have caused, such as an SRV query from an nslookup call embedded in the expression, or when the resolved payload string appears in the response body so you can attribute the lookup to template evaluation.**  
  `high_confidence` · score 0.879 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ssti.fprule.generic_oob_dns_callback_is_not_evidence) states the full boundary.
  sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/crafting-dast-nuclei-templates-for-oob-template-engines-injection-a-practical-guide>

## Impact

- **With Jinja as the engine, it is the Jinja directives inside the injected template that turn template injection into code execution and control of the engine itself, so identifying the engine decides what the finding is worth.**  
  `high_confidence` · score 0.808 · disproved by: Jinja syntax injected into a template that renders as literal text with no directive evaluated and no code execution, refutes this mechanism.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssti-server-side-template-injection/README.md>

## Variant

- **An SSTI variant arises when user input is concatenated into templates rather than passed as data, because the concatenated input is evaluated as template code.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when template syntax is rendered literally and matches the escaped control, so input was treated as data. The distinguishing check is the rendered output versus the escaped control.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **An SSTI variant invokes arbitrary expressions when an attacker influences template input, because the template engine evaluates the injected expressions before rendering.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the arithmetic expression renders literally and matches the literal control, so no expression was invoked. The distinguishing check is the rendered result versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **A server-side template injection variant escapes the template engine sandbox to reach server-side objects, so a template expression can access attributes outside the sandbox's intended scope.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the out-of-scope attribute is inaccessible and the expression fails or renders empty, so the sandbox restricts traversal as intended The distinguishing check is the presence of the out-of-scope value in the probe response versus its absence in the sandboxed control response If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>
- **A server-side template injection variant concatenates user input directly into the template string before rendering, so the input becomes part of the template itself rather than data passed to it.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the submitted directives are rendered as literal text and have no effect on the output structure, so the input is passed as data not concatenated into the template The distinguishing check is the rendered output structure for the directive-bearing input versus the output for the same input rendered as plain text If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/1336.html> · <https://portswigger.net/web-security/server-side-template-injection>

## Bypass

- **Automatic output escaping is an output-context control, not a template-context control, so it prevents an injected value from becoming markup while doing nothing to stop that value from being interpreted as template syntax before rendering.**  
  `high_confidence` · score 0.863 · disproved by: It does protect the response when the only attacker-controlled surface is a template variable whose value is escaped; it does not protect when the attacker controls the template string itself, because the engine parses that string before any escaping is applied, so the escaping layer is downstream of the compromise.
  sources: <https://jinja.palletsprojects.com/en/stable/sandbox/> · <https://twig.symfony.com/doc/templates.html>

## False-positive rules

- **Hypothesis:** A parameter reflecting template-like braces means the template engine evaluates the input
  - **Invalidated by:** the expression was echoed verbatim with no computed result, so the parameter is rendered as data
  - **Rule:** reflected braces are not a finding until a math expression is shown to be evaluated in the response

- **Hypothesis:** A 500 error page on a parameter means the template engine is exposed
  - **Invalidated by:** both errors showed the same framework trace and no template evaluation occurred, so the 500 was a generic application error
  - **Rule:** a 500 error is not a finding until template syntax in the parameter is shown to be evaluated

- **Hypothesis:** A sandboxed template environment is not a security proof, since the documentation states the sandbox alone is not a solution for perfect security and that resource-exhaustion and side-effecting objects remain outside what it prevents.
  - **Invalidated by:** It IS effective for the specific primitive it blocks when attribute and method access are genuinely intercepted, which is why a private-attribute probe is rejected; it is NOT sufficient on its own when the attacker reaches resource exhaustion, a passed-in object with side effects, or an output context the template does not understand, and the report must name which of those was actually shown.
  - **Rule:** A sandboxed template environment is not a security proof, since the documentation states the sandbox alone is not a solution for perfect security and that resource-exhaustion and side-effecting objects remain outside what it prevents.

- **Hypothesis:** A template injection finding is only proved when the response shows the engine evaluating template syntax, not when it shows the payload reflected literally, because a reflection result is explained by ordinary output encoding and proves nothing about the engine.
  - **Invalidated by:** It IS template injection when a sentinel expression is computed and the computed result appears in the response rather than the expression text; it is NOT when the response contains the payload unchanged, in which case the correct finding is reflected content or XSS at most, and the SSTI claim must be withdrawn.
  - **Rule:** A template injection finding is only proved when the response shows the engine evaluating template syntax, not when it shows the payload reflected literally, because a reflection result is explained by ordinary output encoding and proves nothing about the engine.

- **Hypothesis:** A template engine error message that names the injected payload does not prove the payload was evaluated; a compiler or render error can equally be triggered by malformed template syntax, so error text alone is ambiguous evidence.
  - **Invalidated by:** It becomes proof when the error is specific to evaluation rather than to parsing, for example a division or type error raised by a syntactically valid expression, which shows the engine executed past parsing; a generic parse error on malformed braces indicates only that the string reached the parser, which is weaker but still real evidence that the template boundary was crossed.
  - **Rule:** A template engine error message that names the injected payload does not prove the payload was evaluated; a compiler or render error can equally be triggered by malformed template syntax, so error text alone is ambiguous evidence.

- **Hypothesis:** A template expression like {{7*7}} echoed back literally in the response is a false SSTI; the report needs the value 49 to appear where the expression was.
  - **Invalidated by:** If the literal echo only appears in a field the application later renders client-side through a JavaScript template engine, the server did not evaluate it and the report belongs to the client-side class, not to server-side template injection.
  - **Rule:** A template expression like {{7*7}} echoed back literally in the response is a false SSTI; the report needs the value 49 to appear where the expression was.
