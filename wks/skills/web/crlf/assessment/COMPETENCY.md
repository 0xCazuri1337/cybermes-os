# Methodology — CRLF / Header Injection

> Derived from 9 verified items. Regenerate with `python -m wks.methodgen --class crlf --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** User input reaches a header or line boundary the protocol treats as a delimiter.

**References.** CWE-93 · A03:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: fuzz all user inputs reflected in HTTP headers, email headers, logs, protocol commands with %0D%0A; observe response structure changes**

Systematic CRLF detection: 1) Identify all reflection points in HTTP response headers (Location, Set-Cookie, custom headers, error pages). 2) Test each with %0D%0A, %0D, %0A, %0D%0A%0D%0A (double CRLF for body injection). 3) Check response: extra headers, split response, body content after headers. 4) Test email forms with CRLF in fields, check sent email headers. 5) Test log injection via User-Agent, Referer, parameters. 6) Test protocol endpoints (FTP, SMTP) if accessible. Tools: crlfuzz (automated CRLF fuzzing), nuclei crlf templates, custom curl scripts, smuggler for request smuggling.

- *Disproof:* False positives: input reflected in body not headers, encoded output (%0D%0A visible in body), frameworks auto-encoding headers. Must verify actual header injection or response splitting.
- *Evidence:* high_confidence — [crlf-testing-guide](local://crlf-testing-guide); [crlfuzz-tool](local://crlfuzz-tool); [owasp-crlf-detection](local://owasp-crlf-detection)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**CRLF injection in HTTP response headers enables response splitting, cache poisoning, and XSS**

CRLF (Carriage Return Line Feed - %0D%0A) injection in user-controlled input reflected in HTTP response headers allows header injection. Attacker injects %0D%0A to terminate headers and inject new headers or body content. Impact: 1) HTTP Response Splitting: inject second response, cache poisoning. 2) Header Injection: Set-Cookie (session fixation), Location (open redirect), X-Frame-Options (clickjacking), Content-Security-Policy (XSS bypass). 3) XSS via body injection after headers. Vectors: Location header (redirect), Set-Cookie, custom headers, error pages reflecting input in headers. Testing: inject %0D%0A in parameters reflected in headers, observe response structure, verify header injection. Tools: crlfuzz, nuclei crlf templates, custom curl.

- *Disproof:* Input validation stripping CR/LF. Encoding output in headers (percent-encoding). Using header-safe APIs (not string concatenation). Modern frameworks auto-encode headers.
- *Evidence:* high_confidence — [http-response-splitting](local://http-response-splitting); [owasp-crlf](local://owasp-crlf)

**CRLF injection in HTTP request enables request smuggling via Transfer-Encoding/Content-Length confusion**

HTTP Request Smuggling (HRS) exploits differences in how front-end (proxy, CDN, WAF) and back-end servers parse HTTP requests. CRLF injection crafts ambiguous requests: 1) CL.TE: front-end uses Content-Length, back-end uses Transfer-Encoding: chunked. 2) TE.CL: front-end uses Transfer-Encoding, back-end uses Content-Length. 3) TE.TE: both use Transfer-Encoding but one ignores due to obfuscation. Attacker smuggles prefix request that back-end sees as separate request, poisoning subsequent victim requests. Impact: cache poisoning, credential hijack, XSS, bypass WAF. Detection: differential response analysis, timing analysis, smuggled request detection. Tools: smuggler, http-request-smuggler, nuclei smuggling templates.

- *Disproof:* Front-end/back-end using same HTTP parser. Disabling Transfer-Encoding: chunked on front-end. Strict Content-Length validation. HTTP/2 (no ambiguity).
- *Evidence:* high_confidence — [portswigger-smuggling](local://portswigger-smuggling); [reggie-smuggling](local://reggie-smuggling)

**CRLF injection in log entries corrupts log structure, hides attacks, and enables log-based XSS in log viewers**

Log injection: attacker injects CRLF in user input written to logs (User-Agent, Referer, URL parameters, form fields). Creates fake log entries, hides malicious activity, or injects XSS payloads rendered in web-based log viewers (Kibana, Graylog, Splunk web UI, custom log dashboards). Impact: 1) Log forgery: fake entries masking real attack. 2) Log viewer XSS: <script>alert(1)</script> in log viewed in browser. 3) SIEM parsing errors. Testing: send request with User-Agent: Mozilla%0D%0A[FAKE] Attack logged, check log file for injection. Mitigation: structured logging (JSON), log sanitization, log viewer CSP.

- *Disproof:* Structured logging (JSON) prevents injection. Log sanitization (strip CR/LF). Log viewer CSP preventing script execution. SIEM parsers handling multiline.
- *Evidence:* high_confidence — [log-forgery-xss](local://log-forgery-xss); [log-injection](local://log-injection); [owasp-log-injection](local://owasp-log-injection)

**CRLF injection in email headers (From, To, Subject) enables email spoofing, BCC injection, and mail relay abuse**

Email header injection via CRLF in user input (contact forms, registration, password reset). Attacker injects %0D%0A to add BCC, CC, additional To headers, or completely rewrite email. Impact: 1) Spam relay: inject BCC with thousands of addresses. 2) Phishing: inject From header spoofing trusted sender. 3) Data exfiltration: inject BCC to attacker. 4) Account takeover: inject reset link to attacker. Testing: submit form with %0D%0ABcc: attacker@evil.com in name/email field, check sent email headers. Vectors: any user input used in mail() headers.

- *Disproof:* Input validation stripping CR/LF. Using mail libraries that encode headers (PHP mail(), Python smtplib, Node nodemailer). Dedicated email APIs (SendGrid, Mailgun) handle encoding.
- *Evidence:* high_confidence — [email-header-injection](local://email-header-injection); [email-security-best-practices](local://email-security-best-practices); [owasp-email-header-injection](local://owasp-email-header-injection)

**CRLF injection in FTP/SMTP/IMAP commands enables protocol command injection and bypass**

Protocol injection via CRLF in text-based protocols: FTP (USER, PASS, PORT), SMTP (MAIL FROM, RCPT TO, DATA), IMAP, POP3. Attacker injects %0D%0A to terminate current command and inject new protocol commands. FTP: inject PORT command for active mode bypass, inject RETR for file download. SMTP: inject DATA for email spoofing, inject RSET to abort. Testing: connect to service, send command with embedded CRLF, observe protocol response. Requires: user input passed directly to protocol command without validation.

- *Disproof:* Protocol libraries handling command encoding. Input validation. TLS (SMTP/IMAP) doesn't prevent injection but encrypts.
- *Evidence:* high_confidence — [ftp-protocol-injection](local://ftp-protocol-injection); [protocol-injection-crlf](local://protocol-injection-crlf); [smtp-command-injection](local://smtp-command-injection)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: CRLF reflected in response body (not headers) - no header injection possible**

CRLF in response body (HTML, JSON) is not CRLF injection - it's just reflected input. Header injection requires CRLF in HTTP response headers before the blank line separating headers from body. Verification: check raw HTTP response (curl -v, Burp). If CRLF appears after first blank line (in body), not a header injection. Body reflection may be XSS but not CRLF injection.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [crlf-classification](local://crlf-classification); [crlf-vs-body](local://crlf-vs-body); [header-vs-body-injection](local://header-vs-body-injection)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**CRLF injection chains with cache poisoning via HTTP response splitting**

CRLF -> Response Splitting -> Cache Poisoning chain: 1) Inject CRLF in header reflected in response (e.g., Location). 2) Inject second response: HTTP/1.1 200 OK
Content-Type: text/html

<script>malicious</script>. 3) Cache stores second response under victim's request URL. 4) Victims receive poisoned response. Requirements: cacheable endpoint, CRLF in header, no Vary on injected header. Impact: Persistent XSS via cache, mass exploitation.

- *Disproof:* Cache-Control: no-store prevents caching. Vary on injected header. Input validation. Modern CDNs detect response splitting.
- *Evidence:* high_confidence — [cache-poisoning-response-splitting](local://cache-poisoning-response-splitting); [http-cache-poisoning-attacks](local://http-cache-poisoning-attacks); [response-splitting-cache](local://response-splitting-cache)

**CRLF injection chains with session fixation via Set-Cookie header injection**

CRLF -> Set-Cookie Injection -> Session Fixation chain: 1) Find CRLF injection in header (e.g., Location redirect). 2) Inject: %0D%0ASet-Cookie: sessionid=attacker_controlled_value. 3) Victim receives response with attacker's session cookie set. 4) Victim uses application with fixed session. 5) Attacker uses same session ID. Requirements: CRLF in header, session ID in cookie (not HttpOnly from server), no session regeneration on login. Mitigation: HttpOnly cookies, session regeneration on privilege change, input validation.

- *Disproof:* HttpOnly prevents JavaScript access but not cookie setting via header injection. Session regeneration on login breaks fixation. Secure/SameSite cookies limit cross-site use.
- *Evidence:* high_confidence — [owasp-session-fixation](local://owasp-session-fixation); [session-fixation-attacks](local://session-fixation-attacks); [session-fixation-header](local://session-fixation-header)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
