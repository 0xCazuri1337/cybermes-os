# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 51 (supported 37), FP rules 10, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 03:54 — 186 diff lines
- items: 8 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- cmd@current
+++ cmd@new
@@ -15,157 +15,40 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 78 · OWASP A03:2021
-> evidence: 51 items, 37 supported, 10 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Attacker input reaches a shell or process launcher and becomes part of the executed command.
 
 **Also called:** command injection, rce via command, os command injection
 
 
-## Prerequisites (do not start without these)
-
-- A command-injection finding cannot be dismissed because a sanitizer appears on the tainted variable's path, since sanitizers, permissions, and routing conditions in enterprise applications are typically distributed across modules rather than co-located with the sink.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Enumerate every code path from every request-controlled input to the process-spawn sink and show each terminates at an escaping call that provably neutralises shell metacharacters before the spawn, with no bypass via encoding, double-decoding, or an alternate branch. If that holds, the claim is false for that target.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://portswigger.net/web-security/os-command-injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- OS command injection is only reachable when the attacker-controlled string is concatenated into a value handed to a shell interpreter, not merely passed as a discrete element of an argument vector to a process-spawn API.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Show a working end-to-end exploit where the value is passed as a discrete element of an argument vector to a process-spawn API that never invokes a shell interpreter (execve/posix_spawn, or StartProcess with an explicit argv and no cmd.exe). If the metacharacters still execute, the prerequisite as stated is false.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-
-## Recon signals (where to look)
-
-- When an injection point accepts a command separator and the second command runs, but appending trailing padding makes it stop working at a fixed byte count, the cause is upstream storage truncation rather than a filter on metacharacters.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Show that the ceiling position shifts with the position of the metacharacter, or that requests above the ceiling are rejected with a validation error rather than silently accepted-and-truncated. That would indicate input filtering, not storage-width truncation.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/vulnerability-discovery-and-exploitation-trends-in-the-ai-era> · <https://portswigger.net/web-security/os-command-injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-
 ## Techniques (what to change)
 
-- A separator character appended after an otherwise valid argument to a host or exec-style parameter causes the shell to run a second command, and its presence is provable by an outbound callback rather than by response reflection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Show that the outbound connection you observed is emitted by the application's own pre-existing behaviour on that endpoint (for example it always contacts a monitoring or asset-lookup service) rather than by the injected command, by repeating the benign baseline and observing the same callback.
-  - Sources: <https://portswigger.net/web-security/os-command-injection> · <https://nodejs.org/api/child_process.html> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- An injection surface living in an HTTP request HEADER rather than a body parameter is missed by body-focused scanners entirely, so a body-only pass reports clean on a host that is executing attacker-supplied commands.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Show that the server ignores the tested header entirely for command execution - the same header value produces no child process and no outbound callback, and the application's own handling is a plain string compare. Then header-borne injection is not reachable on that target and the coverage gap does not apply.
-  - Sources: <https://owasp.org/www-community/attacks/Command_Injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-api); we confirmed command execution on 2.8.2 and on 2.11.0–2.26.1. Versions 2.9.1 and 2.10.0 carry the field, but no FOIS, so the specific allowlist bypass does not apply there.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when command execution is not confirmed on 2.8.2 or 2.11.0-2.26.1, or when 2.9.1 and 2.10.0 do execute via this bypass despite lacking FOIS. Settle it by running the allowlist bypass PoC on each version in a lab JVM and observing command execution; if the version matrix does not match the claimed coincidence, the version statement is false.
-  - Sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
-- Embedded/CGI web handlers that forward a JSON `form` parameter unsafely into a `popen()`/OS-command context allow command execution by a network-adjacent attacker (Viessmann Vitogate 300 CVE-2025-19494, disclosed Sep 2025), showing the sink is a framework `popen` call rather than an explicit shell string in application code.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the crafted `form` parameter produces no echo marker, delay, or OOB callback while a benign form value works normally, the parameter is not forwarded to a command context on that firmware version.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/web-security/os-command-injection> · <https://windowsforum.com/news/new-vitogate-300-cves-os-command-injection-and-admin-ui-bypass.381908/>
-- If an attacker gains remote command execution on the host operating system, they can exploit the YubiHSM CA’s private key to create and issue certificates.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when remote command execution on the host does not expose the YubiHSM private key or the Keyset password, or when issued certificates cannot be created despite RCE. Settle it by checking whether the registry AuthKeysetPassword is readable and whether the key material can be used to issue certificates from the compromised host; if the key is not accessible or issuance is denied, the claim fails.
-  - Sources: <https://attack.mitre.org/techniques/T1649/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
-- Quoted-string encoding in modern cookie parsers (PortSwigger Research 2025, "phantom $Version cookie") lets an attacker embed separators such as `;`, `,`, `\n`, `\` inside a quoted cookie value so a WAF misses SQLi/command-injection payloads that the backend parser still interprets.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the quoted-cookie payload and its unquoted twin produce identical WAF verdicts and identical backend responses, or the backend treats the quoted value as an opaque string with no separator interpretation, the quoted-string discrepancy is not exploitable on that stack.
-  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://portswigger.net/research/bypassing-wafs-with-the-phantom-version-cookie> · <https://portswigger.net/web-security/sql-injection>
-- The same phantom `$Version` cookie quoted-string encoding that hides SQL separators (see 1.2) also hides command separators (`;`, `,`, `\n`, `\`) from WAF inspection, so a command-injection payload delivered inside a quoted cookie value can execute on the backend while the WAF sees an opaque string.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the quoted-cookie command payload and its unquoted twin are both blocked by the WAF, or both fail to produce a unique echo marker / OOB callback, the cookie parser discrepancy is not exploitable for command injection on that stack.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/research/bypassing-wafs-with-the-phantom-version-cookie> · <https://portswigger.net/web-security/os-command-injection>
-- Where a fixed program (e.g. `ls`, `nslookup`, a converter) is invoked with an argument vector and no shell, an attacker who controls an argument starting with `-` can inject options/flags (e.g. `-aR` turning `ls -l <input>` into a recursive listing) — a CWE-88 weakness distinct from shell-metacharacter CWE-78.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If a leading-dash payload is treated as a literal filename/operand (no option effect, no extra output) and `--` end-of-options handling or allowlisted operand validation is present, argument injection does not exist on that call site.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/88.html>
-
-## Tests
-
-- An in-band OS command injection exists when a shell metacharacter in a parameter causes an injected echo marker string to appear in the HTTP response body.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the marker string does not appear in the response and the trailing argument is not executed as a command, so the parameter is treated as data rather than shell syntax The distinguishing check is the presence of the unique echo marker in the response body for the probe request but not for the baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/web-security/os-command-injection>
-- Blind command injection is proved by a command that produces no response output but causes a measurable time delay or DNS callback from the server.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the injected command produces no delay, no callback, and the response is identical to the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/web-security/os-command-injection>
-- To decide this case, observe: Keep the probe to a single outbound connection and tear the listener down immediately - this is a reachability test, not a payload drop.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cmd.validation.outbound-callback-with-baseline-control-confirms-execution) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/os-command-injection> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- To decide this case, observe: Mechanism: The convincing command-injection evidence is a request/response pair where an injected unique marker string comes back verbatim in the command output or in an out-of-band callback, which separates real execution from a blocked or merely reflected payload.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (cmd.validation.prove_execution_with_a_unique_marker_in_the_output_not_a_timeout) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/os-command-injection> · <https://docs.python.org/3/library/subprocess.html> · <https://nodejs.org/api/child_process.html>
-
-## Validation bar (how to prove it)
-
-- A blind OS command injection is confirmed when an injected ping command measurably delays the HTTP response time compared with the baseline request to the same endpoint.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the probe response time is indistinguishable from the baseline response time across repetitions, so the injected command did not execute The distinguishing check is the median response time of the ping probe versus the median baseline response time for the identical request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/web-security/os-command-injection>
-- A command-injection report is confirmed when the baseline request produces no connection to a test listener and the variant produces exactly one unsolicited connection, and is falsified when the baseline produces the same connection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The benign baseline request produces the same inbound connection to your listener. Then the callback is application behaviour rather than proof of injected execution, and the finding is not validated.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- The convincing command-injection evidence is a request/response pair where an injected unique marker string comes back verbatim in the command output or in an out-of-band callback, which separates real execution from a blocked or merely reflected payload.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the marker never appears anywhere the attacker can observe, there is no proof of execution and the report must stay at attempted-injection; a delay or an error message that echoes the payload back does not demonstrate that a process ran, because the echo alone is explained by reflection into the response.
-  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://docs.python.org/3/library/subprocess.html> · <https://nodejs.org/api/child_process.html>
-
-## False-positive rules (when to reject it)
-
-- A 4xx response to an injected payload is not a defence, because many shells still execute the injected portion and the process status is then swallowed by the application, so a non-2xx proves nothing about whether the injected command ran.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It is a genuine defence only when the payload never reached a shell, shown by an out-of-band absence of any effect including no DNS or callback attempt; a clean error page with no side-channel observation is inconclusive rather than exculpatory, and should be recorded as an untested negative.
-  - Sources: <https://docs.python.org/3/library/subprocess.html> · <https://www.php.net/manual/en/function.escapeshellarg.php>
-- A command-injection endpoint whose payload stops working past a fixed character count is NOT evidence of a working metacharacter filter; it is an unresolved length constraint and the injection remains fully exploitable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Show that the server rejects rather than silently truncates any request exceeding the ceiling, or that a short payload placed after the ceiling boundary still fails. Then the length limit is an enforced control rather than a truncation artefact.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://portswigger.net/web-security/os-command-injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- Applying a whole-command metacharacter escaper and calling the argument safe is the classic false negative, because that function is meant for sanitising a command string rather than for quoting a single argument, and the two goals fail in opposite directions.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS adequate when every attacker-controlled value is passed as a quoted single argument to a function that treats the quote as a boundary; it is NOT adequate when the value is concatenated into a command string and escaped with the command-level routine, because escaping designed for one position does not establish quoting at an argument boundary and can leave separators live.
-  - Sources: <https://docs.python.org/3/library/subprocess.html> · <https://www.php.net/manual/en/function.escapeshellarg.php>
-- Concatenating user input into an argument vector without invoking a shell is not command injection, because the process never parses the argument as shell syntax; the finding only becomes real at the point a shell interpreter is explicitly engaged.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS injection when a shell is invoked explicitly with a single composed string, or when the runtime spawns a shell regardless of the call shape (batch files on Windows being the documented case); it is NOT injection when the value stays a discrete argv element in a call that does not implicitly choose a shell, because metacharacters in an unparsed argument have no meaning.
-  - Sources: <https://docs.python.org/3/library/subprocess.html> · <https://nodejs.org/api/child_process.html>
-- Reject a cmd finding until it is distinguished from the adjacent behaviour this class also covers. "A command-injection finding cannot be dismissed because a sanitizer appears on the tainted variable's path, since sanitizers, permissions, and routing conditions in enterprise applications are typically distributed across modules rather..." and "When an injection point accepts a command separator and the second command runs, but appending trailing padding makes it stop working at a fixed byte count, the cause is upstream storage truncation rather than a filter on metacharacters." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "When an injection point accepts a command separator and the second com" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: When an injection point accepts a command separator and the second command runs, but appending trailing padding makes it stop working at a fixed byte count, the cause is upstream storage truncation rather than a filter on metacharacters.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cmd.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
-- A convincing observation for this class is: Note the alternative validation channel if egress is blocked: command output shaped as a valid header line appears in the response headers rather than the body, which Black Hills exploited when only /etc/passwd returned.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cmd.validation.outbound-callback-with-baseline-control-confirms-execution) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/os-command-injection> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
-- A convincing observation for this class is: The variant is the same hostname followed by a shell command separator and a trivially observable side effect: an outbound request from the server to an address you control.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cmd.tech.command-separator-appended-after-valid-argument) states the full boundary.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://cloud.google.com/blog/topics/threat-intelligence/vulnerability-discovery-and-exploitation-trends-in-the-ai-era>
-
-## Impact framing
-
-- OS command injection is a high/critical-impact flaw: it yields remote code execution with the application's privileges, full server compromise, and the ability to pivot, escalate, exfiltrate data, and maintain persistence.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Command injection is not limited to disclosure of a single file or a trivially low-privilege account: it is a complete server compromise primitive when the process has elevated rights, and even limited-privilege executions chain into pivot, persistence, and data theft. Its severity is why PortSwigger rates it typically High and why it is also listed among the CWE top-25 rank 9 OS command injection weaknesses.
-  - Sources: <https://portswigger.net/kb/issues/00100100_os-command-injection> · <https://secra.es/en/blog/os-command-injection> · <https://www.yeswehack.com/learn-bug-bounty/ultimate-guide-os-command-injection>
... (truncated)
```

## 2026-12-06 04:19 — 21 diff lines
- items: 9 (supported 9), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- cmd@current
+++ cmd@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 78 · OWASP A03:2021
-> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
+> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Attacker input reaches a shell or process launcher and becomes part of the executed command.
@@ -40,6 +40,9 @@
 - Language-specific command injection patterns in PHP (shell_exec, exec, system), Python (os.system, subprocess.shell=True), Node.js (child_process.exec), Java (Runtime.exec), Go (exec.Command with shell)  _(merged 1 duplicate row(s))_
   - **Disproof:** Safe APIs used (argument arrays), no shell=True, language-specific escaping functions applied
   - Sources: <local://go-exec-security> · <local://nodejs-child-process> · <local://owasp-cmd-prevention>
+- OS Command Injection: user input passed to system shell commands without validation (system(), exec(), shell_exec, subprocess)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Avoid shell commands, use native APIs, allowlist input, escape arguments, no shell=True, parameterized commands
+  - Sources: <local://commix-tool> · <local://cwe-78> · <local://mitre-t1059>
 - OS command injection via shell metacharacters (;, &, |, $(), ``, ||, &&, newline) in unsanitized user input passed to system shells  _(merged 1 duplicate row(s))_
   - **Disproof:** No shell invocation, argument arrays used, allowlist validation, input sanitization, least privilege execution
   - Sources: <local://commix-github> · <local://mitre-t1059> · <local://owasp-command-injection>
```

## 2026-12-06 17:39 — 53 diff lines
- items: 17 (supported 17), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- cmd@current
+++ cmd@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 78 · OWASP A03:2021
-> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 17 items, 17 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 Attacker input reaches a shell or process launcher and becomes part of the executed command.
 
@@ -25,31 +25,31 @@
 
 ## Techniques (what to change)
 
-- Argument injection exploits command-line argument parsing (--flag, -o, @file) to inject options without shell metacharacters  _(merged 1 duplicate row(s))_
+- Argument injection exploits command-line argument parsing (--flag, -o, @file) to inject options without shell metacharacters  _(merged 2 duplicate row(s))_
   - **Disproof:** Argument separation with --, allowlist validation, no user input as leading arguments, prefixed paths
   - Sources: <local://argument-injection-research> · <local://defensive-argument-injection> · <local://hackerone-argument-injection>
-- Blind command injection with out-of-band (OOB) exfiltration via DNS (nslookup, dig, curl) and HTTP callbacks  _(merged 1 duplicate row(s))_
+- Blind command injection with out-of-band (OOB) exfiltration via DNS (nslookup, dig, curl) and HTTP callbacks  _(merged 2 duplicate row(s))_
   - **Disproof:** No shell invocation, argument arrays, allowlist validation, egress filtering blocking OOB callbacks
   - Sources: <local://burp-collaborator> · <local://dnslog-cn> · <local://interactsh-github>
-- Code injection (eval, dynamic execution) differs from command injection (OS shell); both allow RCE but via different interpreters  _(merged 1 duplicate row(s))_
+- Code injection (eval, dynamic execution) differs from command injection (OS shell); both allow RCE but via different interpreters  _(merged 2 duplicate row(s))_
   - **Disproof:** No eval/dynamic execution, safe templating with auto-escape, deserialization disabled, sandboxing
   - Sources: <local://deserialization-rce> · <local://mitre-t1059> · <local://owasp-code-injection>
-- Command injection filter bypasses: case variation, encoding, whitespace alternatives ($IFS, ${IFS}, <>, {cmd,arg}, command substitution variations)  _(merged 1 duplicate row(s))_
+- Command injection filter bypasses: case variation, encoding, whitespace alternatives ($IFS, ${IFS}, <>, {cmd,arg}, command substitution variations)  _(merged 2 duplicate row(s))_
   - **Disproof:** Allowlist validation, no shell invocation, semantic WAF, context-aware encoding
   - Sources: <local://bash-brace-expansion> · <local://hackerone-filter-bypass> · <local://payloadsallthethings-bypass>
-- Language-specific command injection patterns in PHP (shell_exec, exec, system), Python (os.system, subprocess.shell=True), Node.js (child_process.exec), Java (Runtime.exec), Go (exec.Command with shell)  _(merged 1 duplicate row(s))_
+- Language-specific command injection patterns in PHP (shell_exec, exec, system), Python (os.system, subprocess.shell=True), Node.js (child_process.exec), Java (Runtime.exec), Go (exec.Command with shell)  _(merged 2 duplicate row(s))_
   - **Disproof:** Safe APIs used (argument arrays), no shell=True, language-specific escaping functions applied
   - Sources: <local://go-exec-security> · <local://nodejs-child-process> · <local://owasp-cmd-prevention>
 - OS Command Injection: user input passed to system shell commands without validation (system(), exec(), shell_exec, subprocess)  _(merged 1 duplicate row(s))_
   - **Disproof:** Avoid shell commands, use native APIs, allowlist input, escape arguments, no shell=True, parameterized commands
   - Sources: <local://commix-tool> · <local://cwe-78> · <local://mitre-t1059>
-- OS command injection via shell metacharacters (;, &, |, $(), ``, ||, &&, newline) in unsanitized user input passed to system shells  _(merged 1 duplicate row(s))_
+- OS command injection via shell metacharacters (;, &, |, $(), ``, ||, &&, newline) in unsanitized user input passed to system shells  _(merged 2 duplicate row(s))_
   - **Disproof:** No shell invocation, argument arrays used, allowlist validation, input sanitization, least privilege execution
   - Sources: <local://commix-github> · <local://mitre-t1059> · <local://owasp-command-injection>
-- Post-exploitation via command injection: persistence (cron, systemd, registry), lateral movement (SSH keys, Pass-the-Hash), privilege escalation (sudo, SUID, kernel exploits)  _(merged 1 duplicate row(s))_
+- Post-exploitation via command injection: persistence (cron, systemd, registry), lateral movement (SSH keys, Pass-the-Hash), privilege escalation (sudo, SUID, kernel exploits)  _(merged 2 duplicate row(s))_
   - **Disproof:** Least privilege, container escape prevention, egress filtering, audit logging, file integrity monitoring
   - Sources: <local://container-escape> · <local://gtfobins-github> · <local://lolbas-github>
-- Windows command injection via cmd.exe metacharacters (&, &&, ||, |, ^, %, FOR loops) and PowerShell injection  _(merged 1 duplicate row(s))_
+- Windows command injection via cmd.exe metacharacters (&, &&, ||, |, ^, %, FOR loops) and PowerShell injection  _(merged 2 duplicate row(s))_
   - **Disproof:** No cmd.exe/PowerShell invocation, argument arrays used, allowlist validation, context-aware escaping
   - Sources: <local://commix-windows> · <local://hackerone-windows-cmd> · <local://ms-process-injection>
 
```
