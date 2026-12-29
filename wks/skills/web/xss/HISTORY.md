# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 109 (supported 105), FP rules 28, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 05:14 — 450 diff lines
- items: 12 (supported 12), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- xss@current
+++ xss@new
@@ -15,409 +15,52 @@
      python -m wks.skillgen -->
 
 > surface `client` · CWE CWE-79 · OWASP A03:2021
-> evidence: 109 items, 105 supported, 28 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 12 items, 12 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 Attacker-controlled data reaches a script execution context in another user's browser without neutralisation.
 
 **Also called:** xss, cross site scripting, stored xss, reflected xss, dom xss
 
 
-## Prerequisites (do not start without these)
-
-- A message listener that never checks the origin of incoming messages turns cross-origin postMessage data into a cross-site scripting vector, because any hostile page can then drive the handler.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A handler that rejects messages whose origin is not the expected one, and never writes the received data into a scriptable sink, is not reachable cross-origin.
-  - Sources: <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting/content-security-policy> · <https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage>
-- An injection-class report stands only when untrusted input is shown reaching an interpreter that acts on it, and for cross-site scripting that interpreter is the browser executing a script, event handler or DOM write rather than text rendered inert.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the same input is provably neutralised by encoding or escaping before it reaches any browser-executed script context, event handler or DOM write, the cross-site scripting claim fails.
-  - Sources: <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting/contexts> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/injections-html-xss-etc.md>
-- An onerror-style inline event handler payload only runs when script-src actually permits inline execution, so the extension CSP has to be read before the payload is called exploitable — 'unsafe-eval' in the policy buys the tester nothing here.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An inline event handler payload firing on a page whose script-src carries only 'unsafe-eval', with no 'unsafe-inline', no matching hash or nonce, and no other executable gadget, refutes this gating.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/contexts> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/browser-extension-pentesting-methodology/browext-xss-example.md>
-- Reflected XSS requires attacker data from the current HTTP request to be embedded unneutralized in that same immediate response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The unique probe value is absent from the immediate HTTP response for that surface, or appears only after a separate later request, making it stored rather than reflected.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting/reflected>
-- Service-worker XSS is only reachable when two prerequisites line up: a place to serve attacker JavaScript from the target origin, either a file upload or a JSONP endpoint whose output can be filled with arbitrary JS, plus an XSS that can load and register that script as the worker.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Registering and controlling a worker script on the origin with neither arbitrary-JS hosting nor a JSONP endpoint that can be made to emit arbitrary JS refutes these as the required prerequisites.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/dom-based> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/xss-cross-site-scripting/abusing-service-workers.md>
-- Stored XSS requires the payload to persist in a server-side store and later render in another user's response, so proof needs two distinct steps.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The payload executes only in the submitting user's own session and never renders for any other user or role.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting/stored>
-- The worker body is the delivery half of the chain: a fetch-event listener that forwards every intercepted request URL off-origin only runs if that script is served from the vulnerable origin, so both the upload path and the JSONP path are worth probing for a real XSS.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A fetch-listener worker registered and intercepting traffic from a script hosted off the vulnerable origin, or a JSONP response whose callback cannot be broken out of, refutes the origin-delivery requirement.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/dom-based> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/xss-cross-site-scripting/abusing-service-workers.md>
-
-## Recon signals (where to look)
-
-- A short unique alphanumeric marker submitted to an entry point and found verbatim in the response is the working precondition signal for reflected XSS.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The marker is absent from the response, appears only encoded in a form that cannot be decoded back into a live context, or is reflected only after a separate later request.
-  - Sources: <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting/reflected>
-- DOM XSS exists only where an attacker-controllable source reaches an execution-capable sink; reading the source alone is not a finding.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The source is read but the value always flows into a safe sink such as textContent or setAttribute, or never reaches any execution-capable sink.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting/dom-based>
-- Reflection alone is not a cross-site scripting finding when the reflected payload sits in the body of a 302: the browser never renders that body, so the injection only counts once it lands somewhere the browser actually parses.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Script executing from a payload delivered only in the body of a 302 response, in a browser that follows the redirect before parsing, refutes this claim.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/content-security-policy> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/xss-cross-site-scripting/README.md>
-- The XSS sink to hunt for in extension code is the pattern of reading a value out of an input, concatenating it into an HTML string and appending the result to the DOM, because that route is open even where the extension CSP blocks eval-like and inline script execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A concatenating handler whose value is escaped or inserted as text before the append, so the same input renders as literal characters with no new element or handler, refutes this sink pattern.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/contexts> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/browser-extension-pentesting-methodology/browext-xss-example.md>
-
 ## Techniques (what to change)
 
-- ** An image pipeline that re-encodes pixels but preserves attacker-controlled EXIF/metadata (comment, XPComment, description) lets stored XSS or info leak via the metadata even though the image pixels themselves are sanitised.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the served file’s metadata contains none of the submitted EXIF strings (stripped to empty / allowlisted values only), there is no EXIF-carried finding for that pipeline.
-  - Sources: <https://secra.es/en/blog/file-upload-vulnerability-webshell-rce> · <https://decryptiondigest.com/blog/file-upload-vulnerability-testing-remediation> · <https://safeguard.sh/resources/blog/unrestricted-file-upload-vulnerabilities-risks-and-fixes>
-- A JSON response served as text/html and interpolated into a page becomes an HTML injection point even though the body is JSON.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The endpoint returns application/json and no code path inserts the response body into an HTML document, so injected markup is never parsed as markup.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting>
-- A reflected or stored cross-site scripting entry point is confirmed when a chosen script payload executes in the page context rather than being escaped into inert text.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the payload is returned HTML-encoded with no executable sink, which shows the output is contextually escaped rather than vulnerable.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/27.%20Cross-Site%20Scripting%20%28XSS%29/Cross-Site%20Scripting%20%28XSS%29.md>
-- An application that backslash-escapes quotes without escaping the backslash itself is bypassed by prefixing the payload with its own backslash.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the application escapes backslashes first, or uses a vetted encoder or JSON serialiser for the value, in which case the attacker's backslash is itself escaped.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts>
-- An href attribute value is already a script-capable context, so a javascript: pseudo-protocol executes script without terminating the attribute at all.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the application URL-encodes the value so the scheme is no longer at the start of the attribute, strips javascript: case-insensitively, or the attribute is rendered inert with no user interaction possible.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts>
-- An injected unclosed attribute makes the browser send the rest of the response to an attacker URL, achieving data capture with no script execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the application escapes or filters the quote and angle-bracket characters that the breakout requires, or if no sensitive data follows the injection point in the response.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://portswigger.net/web-security/cross-site-scripting/dangling-markup>
-- An innerHTML sink will not execute an injected script element, so execution requires an event-handler element such as img or iframe.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the sink is document.write rather than innerHTML, if the browser is one that still runs script elements assigned via innerHTML, or if a separate code path appends the node and executes it.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/dom-based> · <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
-- CVE-2020-9496 is unsafe XML-RPC deserialization in Apache OFBiz 17.12.03; an XML-RPC request can deserialize attacker-controlled data, and NVD also records a cross-site scripting issue in the same component.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when OFBiz is not 17.12.03, the XML-RPC endpoint is disabled or patched, or the request does not reach a deserialization sink.
-  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9496>
-- Click-redress at scale is delivered by injecting a framed or scripted payload into HTTP responses in transit, so the framing decision is made by the victim's browser against attacker-chosen bytes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the responses served to the victim contain no attacker-controlled iframe or script reference - verified by diffing the served HTML against the application's own template output across repeated fetches, with no variance - then nothing was injected in transit and this technique is not in play. A 200 whose body hash is stable and contains only same-origin subresources disproves it.
-  - Sources: <https://security.googleblog.com/2008/02/all-your-iframe-are-point-to-us.html> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
-- Closing an enclosing script tag works because the browser parses HTML before JavaScript, so the injected script is parsed and executed even though the original script is left broken.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the application escapes the closing sequence so the script tag cannot be terminated, or if the value sits inside an external JS file rather than inline HTML, where the browser never re-parses it as markup.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts>
-- DOM-based XSS exists only where an attacker-controllable source reaches a sink that supports dynamic code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the source is read but its value only ever reaches a safe sink such as textContent or setAttribute, or never reaches any execution-capable sink.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/dom-based> · <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
-- Even if you make a mistake in your validation (such as forgetting one out of 100 input fields), appropriate encoding is still likely to protect you from injection-based attacks.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Even if you make a mistake in your validation (such as forgetting one out of 100”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting>
-- In an HTML attribute-value context, terminating the value and adding an event-handler attribute executes script even when angle brackets are blocked.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The quote is escaped or the value re-quoted so no additional attribute can be injected, or a strict CSP blocks inline event handlers outright.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts>
-- In the HTML body context the payload must introduce entirely new tags, because the reflection point has no existing quote or delimiter to escape.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the response is not parsed as HTML at all — for example the endpoint returns application/json and nothing inserts the body into a document — or if every introduced tag is stripped or its event handler neutralised.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/cross-site-scripting/contexts>
-- Injected markup with an id or name attribute creates a window/document property that shadows built-in APIs, turning attacker markup into a live configuration object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This is wrong if the page never reads the clobbered property, if the injected markup cannot set an id or name attribute in that position, or if the code uses getElementById or a scoped lookup that bypasses named property access.
-  - Sources: <https://portswigger.net/web-security/cross-site-scripting/dom-based> · <https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html>
-- Input validation will not always prevent XSS, especially if you are required to support free-form text fields that could contain arbitrary characters.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Input validation will not always prevent XSS, especially if you are required to ”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/79.html> · <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting>
-- Pages that deploy Trusted Types (`createHTML`) are still DOM-XSS exploitable when the app ships a passthrough/default policy (`createHTML: s=>s`, tag-strip only) or when tainted data reaches non-TT sinks (`location.href/hash`, `window.name`, `document.cookie`, `window.open(javascript:)`) that TT does not gate. DIGEST covers CSP nonce bypass but not TT policy/sink gaps.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Enumerate all `trustedTypes.createPolicy` calls and all TT-gated sinks on the page. If every policy enforces a real sanitizer, no passthrough policy exists, and the tainted source never reaches an uncovered sink (verified by a TT violation firing on a probe payload), the bypass fails.
-  - Sources: <https://github.com/Zyrexnn/Cybermes/blob/961a0dd3d2d2f66a07a416ade3b1d4473b64802e/knowledge/hack-skills/skills/xss-cross-site-scripting/ADVANCED_XSS_TRICKS.md> · <https://breachvex.com/learn/xss-mutation> · <https://chs.us/guides/xss/>
-- Payloads inside `<svg><mtext>` / MathML foreign-content integration points are parsed as text by the sanitizer but re-interpreted as HTML by the browser, yielding executable nodes. Systematic sanitizer testing (19,843 payloads across 11 sanitizers) found payloads inert *before* sanitization that become dangerous *after* ("coercion") — the sanitizer creates the vulnerability, O(1) entry cost. Distinct from DIGEST's stored/reflected execution-context rules.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Feed MathML/SVG integration-point and coercion PoCs through the target sanitizer, then `innerHTML`-assign and inspect the live DOM. If the browser DOM contains no executable element and the serialized output equals the sanitizer's tree for all PoCs, coercion does not reproduce.
-  - Sources: <https://github.com/Zyrexnn/Cybermes/blob/961a0dd3d2d2f66a07a416ade3b1d4473b64802e/knowledge/hack-skills/skills/xss-cross-site-scripting/ADVANCED_XSS_TRICKS.md> · <https://github.com/dmbs335/the-map/blob/main/05-client-side/mutation-xss.md> · <https://chs.us/guides/xss/>
-- React and Next.js SSR shift the XSS surface rather than remove it: JSX escapes string values, but server-side rendering of unescaped data plus dangerouslySetInnerHTML / url / style sinks produce XSS that client-side sanitizers cannot reach.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Never use dangerouslySetInnerHTML without sanitizing; scheme-allow-list URLs in href; sanitize style/CSS; use React's built-in escaping and CSP with script-src nonces.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Nextjs_Security_Cheat_Sheet.html> · <https://deepstrike.io/blog/nextjs-security-testing-bug-bounty-guide> · <https://mahsamohajer.com/security>
-- Sanitizer output that parses as safe in the sanitizer's DOM becomes executable when re-parsed by the browser on `innerHTML` assignment. Four DOMPurify ≤3.1.2 bypasses disclosed 2024 (nesting-depth flattening CVE-2024-47875, template-regex CVE-2025-26791, triple-parse `<form>/<table>` in Mermaid, second-order DOM clobbering of `__depth`) mean a payload that is inert in sanitizer logs executes as DOM XSS. DIGEST covers generic sanitizer-bypass and DOM clobbering→textContent, but not serialization-mutation/coercion where the *sanitizer itself* creates the payload.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** On a patched DOMPurify ≥3.1.3/3.2.4 build, take the exact 2024 PoC payloads, sanitize, assign via `innerHTML`, and diff sanitizer-expected tree vs browser DOM. If no new event-handler/`javascript:`/`data:` node appears and no callback fires across all four PoCs, mXSS does not reproduce on this version.
-  - Sources: <https://github.com/dmbs335/the-map/blob/main/05-client-side/mutation-xss.md> · <https://breachvex.com/learn/xss-mutation> · <https://chs.us/guides/xss/>
-- Self-XSS that harms only the attacker's own session becomes effective stored XSS and account takeover when combined with a CSRF-vulnerable field mutation endpoint.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the mutation endpoint enforces a CSRF token, SameSite=Lax/Strict cookies are required, or the field is not stored and rendered.
-  - Sources: <https://owasp.org/www-community/attacks/xss/> · <https://portswigger.net/web-security/cross-site-scripting> · <https://portswigger.net/web-security/csrf>
... (truncated)
```
