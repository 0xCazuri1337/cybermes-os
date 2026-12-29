<!-- GENERATED from db/wks.db — do not edit -->
# OS Command Injection

> surface: `web` · CWE: 78 · OWASP: A03:2021
> maturity: **researching** — 17 items, 17 supported, 0 FP rules, 0 chains

Attacker input reaches a shell or process launcher and becomes part of the executed command.

**Aliases:** command injection, rce via command, os command injection

## Technique

- **Blind command injection with out-of-band (OOB) exfiltration via DNS (nslookup, dig, curl) and HTTP callbacks**  
  `high_confidence` · score 0.89 · disproved by: No shell invocation, argument arrays, allowlist validation, egress filtering blocking OOB callbacks
  sources: <local://burp-collaborator> · <local://dnslog-cn> · <local://interactsh-github> · <local://oob-exfiltration> · <local://portswigger-blind-cmd>
- **OS command injection via shell metacharacters (;, &, |, $(), ``, ||, &&, newline) in unsanitized user input passed to system shells**  
  `high_confidence` · score 0.89 · disproved by: No shell invocation, argument arrays used, allowlist validation, input sanitization, least privilege execution
  sources: <local://commix-github> · <local://mitre-t1059> · <local://owasp-command-injection> · <local://payloadsallthethings-cmd> · <local://portswigger-command-injection>
- **OS Command Injection: user input passed to system shell commands without validation (system(), exec(), shell_exec, subprocess)**  
  `high_confidence` · score 0.89 · disproved by: Avoid shell commands, use native APIs, allowlist input, escape arguments, no shell=True, parameterized commands
  sources: <local://commix-tool> · <local://cwe-78> · <local://mitre-t1059> · <local://owasp-command-injection> · <local://portswigger-command-injection>
- **Blind command injection with out-of-band (OOB) exfiltration via DNS (nslookup, dig, curl) and HTTP callbacks**  
  `high_confidence` · score 0.89 · disproved by: No shell invocation, argument arrays, allowlist validation, egress filtering blocking OOB callbacks
  sources: <local://burp-collaborator> · <local://dnslog-cn> · <local://interactsh-github> · <local://oob-exfiltration> · <local://portswigger-blind-cmd>
- **OS command injection via shell metacharacters (;, &, |, $(), ``, ||, &&, newline) in unsanitized user input passed to system shells**  
  `high_confidence` · score 0.89 · disproved by: No shell invocation, argument arrays used, allowlist validation, input sanitization, least privilege execution
  sources: <local://commix-github> · <local://mitre-t1059> · <local://owasp-command-injection> · <local://payloadsallthethings-cmd> · <local://portswigger-command-injection>
- **Code injection (eval, dynamic execution) differs from command injection (OS shell); both allow RCE but via different interpreters**  
  `high_confidence` · score 0.8625 · disproved by: No eval/dynamic execution, safe templating with auto-escape, deserialization disabled, sandboxing
  sources: <local://deserialization-rce> · <local://mitre-t1059> · <local://owasp-code-injection> · <local://payloadsallthethings-code> · <local://portswigger-ssti>
- **Windows command injection via cmd.exe metacharacters (&, &&, ||, |, ^, %, FOR loops) and PowerShell injection**  
  `high_confidence` · score 0.8625 · disproved by: No cmd.exe/PowerShell invocation, argument arrays used, allowlist validation, context-aware escaping
  sources: <local://commix-windows> · <local://hackerone-windows-cmd> · <local://ms-process-injection> · <local://payloadsallthethings-windows-cmd> · <local://portswigger-windows-cmd>
- **Code injection (eval, dynamic execution) differs from command injection (OS shell); both allow RCE but via different interpreters**  
  `high_confidence` · score 0.8625 · disproved by: No eval/dynamic execution, safe templating with auto-escape, deserialization disabled, sandboxing
  sources: <local://deserialization-rce> · <local://mitre-t1059> · <local://owasp-code-injection> · <local://payloadsallthethings-code> · <local://portswigger-ssti>
- **Windows command injection via cmd.exe metacharacters (&, &&, ||, |, ^, %, FOR loops) and PowerShell injection**  
  `high_confidence` · score 0.8625 · disproved by: No cmd.exe/PowerShell invocation, argument arrays used, allowlist validation, context-aware escaping
  sources: <local://commix-windows> · <local://hackerone-windows-cmd> · <local://ms-process-injection> · <local://payloadsallthethings-windows-cmd> · <local://portswigger-windows-cmd>
- **Command injection filter bypasses: case variation, encoding, whitespace alternatives ($IFS, ${IFS}, <>, {cmd,arg}, command substitution variations)**  
  `high_confidence` · score 0.8265 · disproved by: Allowlist validation, no shell invocation, semantic WAF, context-aware encoding
  sources: <local://bash-brace-expansion> · <local://hackerone-filter-bypass> · <local://payloadsallthethings-bypass> · <local://portswigger-bypass> · <local://shell-ifs>
- **Command injection filter bypasses: case variation, encoding, whitespace alternatives ($IFS, ${IFS}, <>, {cmd,arg}, command substitution variations)**  
  `high_confidence` · score 0.8265 · disproved by: Allowlist validation, no shell invocation, semantic WAF, context-aware encoding
  sources: <local://bash-brace-expansion> · <local://hackerone-filter-bypass> · <local://payloadsallthethings-bypass> · <local://portswigger-bypass> · <local://shell-ifs>
- **Argument injection exploits command-line argument parsing (--flag, -o, @file) to inject options without shell metacharacters**  
  `high_confidence` · score 0.799 · disproved by: Argument separation with --, allowlist validation, no user input as leading arguments, prefixed paths
  sources: <local://argument-injection-research> · <local://defensive-argument-injection> · <local://hackerone-argument-injection> · <local://nccgroup-argument-injection> · <local://portswigger-argument-injection>
- **Language-specific command injection patterns in PHP (shell_exec, exec, system), Python (os.system, subprocess.shell=True), Node.js (child_process.exec), Java (Runtime.exec), Go (exec.Command with shell)**  
  `high_confidence` · score 0.799 · disproved by: Safe APIs used (argument arrays), no shell=True, language-specific escaping functions applied
  sources: <local://go-exec-security> · <local://nodejs-child-process> · <local://owasp-cmd-prevention> · <local://php-escapeshellarg> · <local://python-subprocess-security>
- **Post-exploitation via command injection: persistence (cron, systemd, registry), lateral movement (SSH keys, Pass-the-Hash), privilege escalation (sudo, SUID, kernel exploits)**  
  `high_confidence` · score 0.799 · disproved by: Least privilege, container escape prevention, egress filtering, audit logging, file integrity monitoring
  sources: <local://container-escape> · <local://gtfobins-github> · <local://lolbas-github> · <local://mitre-post-exploitation> · <local://peas-github>
- **Argument injection exploits command-line argument parsing (--flag, -o, @file) to inject options without shell metacharacters**  
  `high_confidence` · score 0.799 · disproved by: Argument separation with --, allowlist validation, no user input as leading arguments, prefixed paths
  sources: <local://argument-injection-research> · <local://defensive-argument-injection> · <local://hackerone-argument-injection> · <local://nccgroup-argument-injection> · <local://portswigger-argument-injection>
- **Language-specific command injection patterns in PHP (shell_exec, exec, system), Python (os.system, subprocess.shell=True), Node.js (child_process.exec), Java (Runtime.exec), Go (exec.Command with shell)**  
  `high_confidence` · score 0.799 · disproved by: Safe APIs used (argument arrays), no shell=True, language-specific escaping functions applied
  sources: <local://go-exec-security> · <local://nodejs-child-process> · <local://owasp-cmd-prevention> · <local://php-escapeshellarg> · <local://python-subprocess-security>
- **Post-exploitation via command injection: persistence (cron, systemd, registry), lateral movement (SSH keys, Pass-the-Hash), privilege escalation (sudo, SUID, kernel exploits)**  
  `high_confidence` · score 0.799 · disproved by: Least privilege, container escape prevention, egress filtering, audit logging, file integrity monitoring
  sources: <local://container-escape> · <local://gtfobins-github> · <local://lolbas-github> · <local://mitre-post-exploitation> · <local://peas-github>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
