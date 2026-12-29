<!-- GENERATED from db/wks.db — do not edit -->
# CRLF / Header Injection

> surface: `web` · CWE: 93 · OWASP: A03:2021
> maturity: **researching** — 9 items, 9 supported, 1 FP rules, 0 chains

User input reaches a header or line boundary the protocol treats as a delimiter.

**Aliases:** crlf injection, header injection, response splitting

## Signal

- **Detection methodology: fuzz all user inputs reflected in HTTP headers, email headers, logs, protocol commands with %0D%0A; observe response structure changes**  
  `high_confidence` · score 0.909 · disproved by: False positives: input reflected in body not headers, encoded output (%0D%0A visible in body), frameworks auto-encoding headers. Must verify actual header injection or response splitting.
  sources: <local://crlf-testing-guide> · <local://crlfuzz-tool> · <local://owasp-crlf-detection>

## Technique

- **CRLF injection in HTTP response headers enables response splitting, cache poisoning, and XSS**  
  `high_confidence` · score 0.929 · disproved by: Input validation stripping CR/LF. Encoding output in headers (percent-encoding). Using header-safe APIs (not string concatenation). Modern frameworks auto-encode headers.
  sources: <local://http-response-splitting> · <local://owasp-crlf>
- **CRLF injection in HTTP request enables request smuggling via Transfer-Encoding/Content-Length confusion**  
  `high_confidence` · score 0.9015 · disproved by: Front-end/back-end using same HTTP parser. Disabling Transfer-Encoding: chunked on front-end. Strict Content-Length validation. HTTP/2 (no ambiguity).
  sources: <local://portswigger-smuggling> · <local://reggie-smuggling>
- **CRLF injection in log entries corrupts log structure, hides attacks, and enables log-based XSS in log viewers**  
  `high_confidence` · score 0.8455 · disproved by: Structured logging (JSON) prevents injection. Log sanitization (strip CR/LF). Log viewer CSP preventing script execution. SIEM parsers handling multiline.
  sources: <local://log-forgery-xss> · <local://log-injection> · <local://owasp-log-injection>
- **CRLF injection in email headers (From, To, Subject) enables email spoofing, BCC injection, and mail relay abuse**  
  `high_confidence` · score 0.8265 · disproved by: Input validation stripping CR/LF. Using mail libraries that encode headers (PHP mail(), Python smtplib, Node nodemailer). Dedicated email APIs (SendGrid, Mailgun) handle encoding.
  sources: <local://email-header-injection> · <local://email-security-best-practices> · <local://owasp-email-header-injection>
- **CRLF injection in FTP/SMTP/IMAP commands enables protocol command injection and bypass**  
  `high_confidence` · score 0.8265 · disproved by: Protocol libraries handling command encoding. Input validation. TLS (SMTP/IMAP) doesn't prevent injection but encrypts.
  sources: <local://ftp-protocol-injection> · <local://protocol-injection-crlf> · <local://smtp-command-injection>

## Fp Rule

- **False positive: CRLF reflected in response body (not headers) - no header injection possible**  
  `high_confidence` · score 0.782 · disproved by: N/A - false positive rule.
  sources: <local://crlf-classification> · <local://crlf-vs-body> · <local://header-vs-body-injection>

## Chain Link

- **CRLF injection chains with cache poisoning via HTTP response splitting**  
  `high_confidence` · score 0.945 · disproved by: Cache-Control: no-store prevents caching. Vary on injected header. Input validation. Modern CDNs detect response splitting.
  sources: <local://cache-poisoning-response-splitting> · <local://http-cache-poisoning-attacks> · <local://response-splitting-cache>
- **CRLF injection chains with session fixation via Set-Cookie header injection**  
  `high_confidence` · score 0.854 · disproved by: HttpOnly prevents JavaScript access but not cookie setting via header injection. Session regeneration on login breaks fixation. Secure/SameSite cookies limit cross-site use.
  sources: <local://owasp-session-fixation> · <local://session-fixation-attacks> · <local://session-fixation-header>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
