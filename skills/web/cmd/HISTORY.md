# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 37 (supported 37), FP rules 10, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 121 diff lines
- items: 37 (supported 37), FP rules 10, chains 1, state mature

```diff
--- cmd@current
+++ cmd@new
@@ -187,3 +187,118 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/web/cmd/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id cmd`
+
+
+## Purpose & Scope
+
+Hunting skill for **OS Command Injection** (class `cmd`, surface `web`, CWE 78, OWASP A03:2021). Scope: detect and validate this weakness class against in-scope targets only. 37 curated items (37 supported), 10 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- When an injection point accepts a command separator and the second command runs, but appending trailing padding makes it stop working at a fixed byte count, the cause is upstream storage truncation rather than a filter on metacharacters.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show that the ceiling position shifts with the position of the metacharacter, or that requests above the ceiling are rejected with a validation error rather than silently accepted-and-truncated. That would indicate input filtering, not storage-width truncation.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/vulnerability-discovery-and-exploitation-trends-in-the-ai-era> · <https://portswigger.net/web-security/os-command-injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+
+
+## Prerequisites & Inputs
+
+- A command-injection finding cannot be dismissed because a sanitizer appears on the tainted variable's path, since sanitizers, permissions, and routing conditions in enterprise applications are typically distributed across modules rather than co-located with the sink.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Enumerate every code path from every request-controlled input to the process-spawn sink and show each terminates at an escaping call that provably neutralises shell metacharacters before the spawn, with no bypass via encoding, double-decoding, or an alternate branch. If that holds, the claim is false for that target.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://portswigger.net/web-security/os-command-injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+- OS command injection is only reachable when the attacker-controlled string is concatenated into a value handed to a shell interpreter, not merely passed as a discrete element of an argument vector to a process-spawn API.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show a working end-to-end exploit where the value is passed as a discrete element of an argument vector to a process-spawn API that never invokes a shell interpreter (execve/posix_spawn, or StartProcess with an explicit argv and no cmd.exe). If the metacharacters still execute, the prerequisite as stated is false.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A separator character appended after an otherwise valid argument to a host or exec-style parameter causes the shell to run a second command, and its presence is provable by an outbound callback rather than by response reflection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show that the outbound connection you observed is emitted by the application's own pre-existing behaviour on that endpoint (for example it always contacts a monitoring or asset-lookup service) rather than by the injected command, by repeating the benign baseline and observing the same callback.
+  - Sources: <https://portswigger.net/web-security/os-command-injection> · <https://nodejs.org/api/child_process.html> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+- An injection surface living in an HTTP request HEADER rather than a body parameter is missed by body-focused scanners entirely, so a body-only pass reports clean on a host that is executing attacker-supplied commands.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show that the server ignores the tested header entirely for command execution - the same header value produces no child process and no outbound callback, and the application's own handling is a plain string compare. Then header-borne injection is not reachable on that target and the coverage gap does not apply.
+  - Sources: <https://owasp.org/www-community/attacks/Command_Injection> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+- Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-api); we confirmed command execution on 2.8.2 and on 2.11.0–2.26.1. Versions 2.9.1 and 2.10.0 carry the field, but no FOIS, so the specific allowlist bypass does not apply there.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when command execution is not confirmed on 2.8.2 or 2.11.0-2.26.1, or when 2.9.1 and 2.10.0 do execute via this bypass despite lacking FOIS. Settle it by running the allowlist bypass PoC on each version in a lab JVM and observing command execution; if the version matrix does not match the claimed coincidence, the version statement is false.
+  - Sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
+- Embedded/CGI web handlers that forward a JSON `form` parameter unsafely into a `popen()`/OS-command context allow command execution by a network-adjacent attacker (Viessmann Vitogate 300 CVE-2025-19494, disclosed Sep 2025), showing the sink is a framework `popen` call rather than an explicit shell string in application code.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If the crafted `form` parameter produces no echo marker, delay, or OOB callback while a benign form value works normally, the parameter is not forwarded to a command context on that firmware version.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/web-security/os-command-injection> · <https://windowsforum.com/news/new-vitogate-300-cves-os-command-injection-and-admin-ui-bypass.381908/>
+- If an attacker gains remote command execution on the host operating system, they can exploit the YubiHSM CA’s private key to create and issue certificates.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when remote command execution on the host does not expose the YubiHSM private key or the Keyset password, or when issued certificates cannot be created despite RCE. Settle it by checking whether the registry AuthKeysetPassword is readable and whether the key material can be used to issue certificates from the compromised host; if the key is not accessible or issuance is denied, the claim fails.
+  - Sources: <https://attack.mitre.org/techniques/T1649/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
+- Quoted-string encoding in modern cookie parsers (PortSwigger Research 2025, "phantom $Version cookie") lets an attacker embed separators such as `;`, `,`, `\n`, `\` inside a quoted cookie value so a WAF misses SQLi/command-injection payloads that the backend parser still interprets.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If the quoted-cookie payload and its unquoted twin produce identical WAF verdicts and identical backend responses, or the backend treats the quoted value as an opaque string with no separator interpretation, the quoted-string discrepancy is not exploitable on that stack.
+  - Sources: <https://cwe.mitre.org/data/definitions/89.html> · <https://portswigger.net/research/bypassing-wafs-with-the-phantom-version-cookie> · <https://portswigger.net/web-security/sql-injection>
+- The same phantom `$Version` cookie quoted-string encoding that hides SQL separators (see 1.2) also hides command separators (`;`, `,`, `\n`, `\`) from WAF inspection, so a command-injection payload delivered inside a quoted cookie value can execute on the backend while the WAF sees an opaque string.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If the quoted-cookie command payload and its unquoted twin are both blocked by the WAF, or both fail to produce a unique echo marker / OOB callback, the cookie parser discrepancy is not exploitable for command injection on that stack.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/research/bypassing-wafs-with-the-phantom-version-cookie> · <https://portswigger.net/web-security/os-command-injection>
+- Where a fixed program (e.g. `ls`, `nslookup`, a converter) is invoked with an argument vector and no shell, an attacker who controls an argument starting with `-` can inject options/flags (e.g. `-aR` turning `ls -l <input>` into a recursive listing) — a CWE-88 weakness distinct from shell-metacharacter CWE-78.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If a leading-dash payload is treated as a literal filename/operand (no option effect, no extra output) and `--` end-of-options handling or allowlisted operand validation is present, argument injection does not exist on that call site.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/88.html>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: When an injection point accepts a command separator and the second command runs, but appending trailing padding makes it stop working at a fixed byte count, the cause is upstream storage truncation rather than a filter on metacharacters.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cmd.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
+- A convincing observation for this class is: Note the alternative validation channel if egress is blocked: command output shaped as a valid header line appears in the response headers rather than the body, which Black Hills exploited when only /etc/passwd returned.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cmd.validation.outbound-callback-with-baseline-control-confirms-execution) states the full boundary.
+  - Sources: <https://portswigger.net/web-security/os-command-injection> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+- A convincing observation for this class is: The variant is the same hostname followed by a shell command separator and a trivially observable side effect: an outbound request from the server to an address you control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (cmd.tech.command-separator-appended-after-valid-argument) states the full boundary.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html> · <https://cloud.google.com/blog/topics/threat-intelligence/vulnerability-discovery-and-exploitation-trends-in-the-ai-era>
+
+
+## Validation & False-Positive Rejection
+
+- A blind OS command injection is confirmed when an injected ping command measurably delays the HTTP response time compared with the baseline request to the same endpoint.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe response time is indistinguishable from the baseline response time across repetitions, so the injected command did not execute The distinguishing check is the median response time of the ping probe versus the median baseline response time for the identical request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://portswigger.net/web-security/os-command-injection>
+- A command-injection report is confirmed when the baseline request produces no connection to a test listener and the variant produces exactly one unsolicited connection, and is falsified when the baseline produces the same connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The benign baseline request produces the same inbound connection to your listener. Then the callback is application behaviour rather than proof of injected execution, and the finding is not validated.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023> · <https://www.blackhillsinfosec.com/os-command-injection-pain-gain>
+- The convincing command-injection evidence is a request/response pair where an injected unique marker string comes back verbatim in the command output or in an out-of-band callback, which separates real execution from a blocked or merely reflected payload.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the marker never appears anywhere the attacker can observe, there is no proof of execution and the report must stay at attempted-injection; a delay or an error message that echoes the payload back does not demonstrate that a process ran, because the echo alone is explained by reflection into the response.
+  - Sources: <https://cwe.mitre.org/data/definitions/78.html> · <https://docs.python.org/3/library/subprocess.html> · <https://nodejs.org/api/child_process.html>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A parameter value containing a semicolon means the shell will execute the trailing text** — killed by: the marker never appeared and the trailing text was treated as part of the product ID, so the parameter is quoted for the shell
+- **A slow response to a file request means an injected sleep command executed** — killed by: the sleep probe and baseline times overlapped, so the delay came from the backend and not from command execution
+- **A 4xx response to an injected payload is not a defence, because many shells still execute the injected portion and the process status is then swallowed by the application, so a non-2xx proves nothing about whether the injected command ran.** — killed by: It is a genuine defence only when the payload never reached a shell, shown by an out-of-band absence of any effect including no DNS or callback attempt; a clean error page with no side-channel observation is inconclusive rather than exculpatory, and should be recorded as an untested negative.
+- **Concatenating user input into an argument vector without invoking a shell is not command injection, because the process never parses the argument as shell syntax; the finding only becomes real at the point a shell interpreter is explicitly engaged.** — killed by: It IS injection when a shell is invoked explicitly with a single composed string, or when the runtime spawns a shell regardless of the call shape (batch files on Windows being the documented case); it is NOT injection when the value stays a discrete argv element in a call that does not implicitly choose a shell, because metacharacters in an unparsed argument have no meaning.
+- **Applying a whole-command metacharacter escaper and calling the argument safe is the classic false negative, because that function is meant for sanitising a command string rather than for quoting a single argument, and the two goals fail in opposite directions.** — killed by: It IS adequate when every attacker-controlled value is passed as a quoted single argument to a function that treats the quote as a boundary; it is NOT adequate when the value is concatenated into a command string and escaped with the command-level routine, because escaping designed for one position does not establish quoting at an argument boundary and can leave separators live.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: 78
+- OWASP: A03:2021
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
... (truncated)
```
