<!-- GENERATED from db/wks.db — do not edit -->
# Cross-Site Scripting

> surface: `client` · CWE: CWE-79 · OWASP: A03:2021
> maturity: **researching** — 12 items, 12 supported, 0 FP rules, 0 chains

Attacker-controlled data reaches a script execution context in another user's browser without neutralisation.

**Aliases:** xss, cross site scripting, stored xss, reflected xss, dom xss

## Technique

- **Reflected XSS: user input reflected in response without proper output encoding allows script execution in victim browser**  
  `high_confidence` · score 0.945 · disproved by: Context-aware output encoding, CSP with strict directives, HttpOnly/SameSite cookies, X-Frame-Options
  sources: <local://cwe-79> · <local://mitre-t1059-007> · <local://owasp-xss> · <local://owasp-xss-cheatsheet> · <local://portswigger-reflected-xss>
- **CSP Bypass techniques: JSONP, AngularJS, nonce leakage, CDN, unsafe-inline, unsafe-eval, strict-dynamic**  
  `high_confidence` · score 0.9175 · disproved by: Remove unsafe-inline/unsafe-eval, nonce/hash for inline, strict-dynamic with trusted only, no JSONP, secure nonce
  sources: <local://csp-bypass> · <local://cve-2020-15958> · <local://google-csp-evaluator> · <local://portswigger-csp> · <local://strict-dynamic>
- **Stored XSS: malicious script persisted in database/storage and executed when victims view affected pages**  
  `high_confidence` · score 0.89 · disproved by: Input validation + output encoding, CSP with nonce/hash, DOMPurify sanitization, Content-Type text/plain for uploads
  sources: <local://cwe-79-stored> · <local://dompurify> · <local://mutation-xss> · <local://owasp-stored-xss> · <local://portswigger-stored-xss>
- **Mutation XSS (mXSS): browser HTML parser behavior differences bypass string-based sanitizers**  
  `high_confidence` · score 0.8815 · disproved by: Parser-aware sanitizers (DOMPurify 3.0+), Trusted Types API, avoid innerHTML, safe DOM APIs
  sources: <local://cure53-mxss> · <local://dompurify-mxss> · <local://html-parser-spec> · <local://mxss-research> · <local://trusted-types-mxss>
- **DOM XSS: client-side JavaScript reads attacker-controlled data and passes it to dangerous sinks (location.href, innerHTML, eval) without sanitization**  
  `high_confidence` · score 0.8625 · disproved by: Safe sinks (textContent), DOMPurify before dangerous sinks, CSP, Trusted Types API, avoid eval
  sources: <local://cwe-79-dom> · <local://google-csp-bypass> · <local://owasp-dom-xss> · <local://portswigger-dom-xss> · <local://trusted-types>
- **SVG-based XSS: malicious SVG files uploaded as images execute scripts when viewed directly or embedded**  
  `high_confidence` · score 0.854 · disproved by: Content-Type enforcement, DOMPurify SVG sanitization, separate upload domain, Content-Disposition attachment, CSP img-src
  sources: <local://content-disposition> · <local://cve-2019-5422> · <local://dompurify-svg> · <local://owasp-svg-xss> · <local://portswigger-svg-xss>
- **WebSocket XSS: unvalidated WebSocket messages passed to dangerous sinks enable XSS**  
  `high_confidence` · score 0.8455 · disproved by: Validate Origin on handshake, sanitize WebSocket messages, wss://, message schema validation
  sources: <local://cswsh> · <local://portswigger-websocket> · <local://rfc6455> · <local://websocket-sanitize> · <local://websocket-security>
- **PDF-based XSS: malicious PDF files with embedded JavaScript execute in browser PDF viewers**  
  `high_confidence` · score 0.818 · disproved by: Content-Disposition attachment, nosniff, CSP object-src none, PDF.js sanitization, convert to image
  sources: <local://cve-2019-8641> · <local://pdf-javascript> · <local://pdfjs-security> · <local://portswigger-pdf-xss> · <local://x-content-type-options>
- **postMessage XSS: cross-origin messaging without origin validation allows attacker-controlled data into sinks**  
  `high_confidence` · score 0.799 · disproved by: Validate event.origin against allowlist, structured message format, avoid dangerous sinks, MessageChannel
  sources: <local://cwe-346> · <local://google-postmessage> · <local://mdn-postmessage> · <local://messagechannel> · <local://portswigger-postmessage>
- **Prototype Pollution to XSS: polluting Object.prototype enables gadget chains leading to DOM XSS**  
  `high_confidence` · score 0.799 · disproved by: Object.freeze(Object.prototype), Map instead of objects, validate JSON schemas, avoid recursive merge, Node.js --no-proto
  sources: <local://cve-2021-23337> · <local://lodash-proto-pollution> · <local://node-no-proto> · <local://portswigger-proto-pollution> · <local://proto-pollution-xss>
- **AngularJS Sandbox Escape: template injection in AngularJS 1.x leads to XSS despite sandbox**  
  `high_confidence` · score 0.7905 · disproved by: Upgrade to Angular 2+, CSP, avoid user input in AngularJS templates, strict $sanitize
  sources: <local://angularjs-eol> · <local://angularjs-sandbox> · <local://cve-2019-10768> · <local://gareth-heyes-angular> · <local://portswigger-angularjs>
- **CSS Injection leading to XSS: attacker-controlled CSS enables script execution via expression(), @import, or CSS exfiltration**  
  `high_confidence` · score 0.763 · disproved by: CSS context escaping, CSP style-src 'self', disallow user CSS input, validate with allowlist
  sources: <local://csp-style-src> · <local://css-exfiltration> · <local://cwe-79-css> · <local://owasp-css-injection> · <local://portswigger-css-injection>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
