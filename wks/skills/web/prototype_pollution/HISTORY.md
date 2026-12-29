# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 55 (supported 39), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:49 — 186 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- prototype_pollution@current
+++ prototype_pollution@new
@@ -15,166 +15,31 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 1321 · OWASP A08:2021
-> evidence: 55 items, 39 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Caller input reaches a property write path that mutates a shared prototype.
 
 **Also called:** prototype pollution, pp, object prototype pollution
 
 
-## Prerequisites (do not start without these)
-
-- A deserializer that applies assignments addressed by a caller-supplied path string is prototype-pollutable even when the path is validated as a string, because the destination path may itself contain __proto__ or constructor.prototype segments.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Send the same payload with the destination path rewritten to a benign key such as user.name; if the destination path is validated against a pattern that excludes __proto__ and constructor, or the assignment is performed with a key that cannot address a prototype, then caller-controlled path addressing does not exist here and the claim is false.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.sonarsource.com/scripting-outside-the-box-api-client-security-risks-part-1/>
-- Prototype pollution is a JavaScript vulnerability that enables an attacker to add arbitrary properties to global object prototypes, which may then be inherited by user-defined objects.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if the application rejects or recursively sanitizes '__proto__', 'constructor', and 'prototype' keys before merging, if untrusted input is never merged into shared objects, or if targets use Object.create(null) with frozen prototypes so that no object inherits from Object.prototype.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://portswigger.net/web-security/prototype-pollution>
-- Prototype pollution requires an untrusted JSON body or query object to reach a sink that merges, extends, clones or deep-assigns it into a server-side object; where user input is only read as a scalar and never merged, no payload can pollute Object.prototype.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Post {"__proto__":{"polluted":"yes"}} and then, in a SEPARATE request to an unrelated endpoint, read the value back on a fresh object: if ({}).polluted is undefined and no observable behaviour anywhere changes, there is no reachable merge sink and the prerequisite claim is false for that endpoint.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.sonarsource.com/etherpad-code-execution-vulnerabilities/> · <https://portswigger.net/web-security/prototype-pollution>
-
-## Recon signals (where to look)
-
-- After a request carrying a __proto__ key, a later request that never repeats the payload shows an inherited property the application never set, which indicates real prototype pollution rather than a rejected input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the extra property is visible only in the response to the payload request itself, disappears on the next request, and never appears on an object the application builds independently, then the payload was accepted as ordinary data and nothing was written to Object.prototype: the signal is per-request echo, not pollution.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto>
-- Observable signals that a source is pollutable: sending crafted input (query/fragment with __proto__[prop], JSON with an '__proto__' key, or a web message) and observing Object.prototype in the browser console gain a new property; on the server, the same input should not change Object.prototype, so a comparison of object graphs or a forced prototype-key resolution confirms the vector.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if the application never merges untrusted input into shared objects, if all merges are schema-validated, or if the target uses Object.create(null).
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://portswigger.net/web-security/prototype-pollution/client-side>
-
 ## Techniques (what to change)
 
-- A vulnerable code pattern where this can happen is, for instance, obj[a][b] = c : if the attacker controls the values of a , b and c , they can set " __proto__ " for a , the property name for b , and the property value for c .  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerable code pattern where this can happen is, for instance, obj[a][b] = c ”) does not occur under a test that isolates that control.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/parse>
-- Prototype Pollution occurs when attackers can gain control over properties of a prototype.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Prototype Pollution occurs when attackers can gain control over properties of a ”) does not occur under a test that isolates that control.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.orange.tw/posts/2023-08-2023-webconf-the-evolution-of-web-security/>
-- Prototype pollution sources include the URL query string and fragment (hash) via keys such as __proto__[prop] or __proto__.prop, JSON input parsed by JSON.parse (whose keys are arbitrary strings), and web messages; any of these can write to a prototype when merged recursively.  _(merged 2 duplicate row(s))_
-  - **Disproof:** The claim is false if the merge never uses controller-supplied keys, if keys are strictly allowlisted, if the merge targets an Object.create(null) object, or if the merge validates that '__proto__' and 'constructor' resolve to the object itself rather than the prototype.
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution> · <https://portswigger.net/web-security/prototype-pollution>
-- UOPF uses `undefined` properties as concolic symbols to automatically detect and chain PP gadgets in Node.js template engines to RCE (IEEE S&P 2024), outperforming Silent Spring — the gadget is in the *template engine's* handling of undefined, not a generic merge sink.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The template engine handles undefined keys safely / the chained gadget does not reach a sink; a fresh object after the payload shows no inherited property.
-  - Sources: <https://link.springer.com/chapter/10.1007/978-3-032-21174-3_26> · <https://www.semanticscholar.org/paper/Follow-My-Flow:-Unveiling-Client-Side-Prototype-One-Kang-Lyu/6809e9c549c9b361e4d4ea7facb9a76342a3cb1e>
-- When an app strips the literal key __proto__ from request bodies, the same pollution succeeds via {"constructor":{"prototype":{"<key>":"<value>"}}} because the prototype is still reachable as obj.constructor.prototype.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the constructor spelling is stripped, coerced to a string, or the merge sink copies own properties only into a null-prototype target, then neither payload reaches a prototype and no inherited key appears on a fresh object: the bypass claim is false for that sink.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.sonarsource.com/scripting-outside-the-box-api-client-security-risks-part-1/> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/parse>
-
-## Tests
-
-- A product that does not control modifications of object prototype attributes lets an attacker pollute the prototype, because upstream input can initialize or update prototype properties.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an input naming a prototype attribute does not change properties on a new object and the result matches the baseline, so pollution did not occur. The distinguishing check is the new-object property with the prototype input versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://portswigger.net/web-security/prototype-pollution>
-- A prototype pollution test is proven when a merge operation assigns nested properties to the prototype instead of the target object, because the polluted property appears on every object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a fresh object shows no polluted property and matches the baseline, so the merge did not pollute the prototype. The distinguishing check is the fresh-object property versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://portswigger.net/web-security/prototype-pollution>
-- Prototype pollution is proved by supplying a __proto__ or constructor property in a JSON payload and observing the polluted property on a new object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the polluted property does not appear on a new object and Object.prototype remains unchanged after the payload.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://portswigger.net/web-security/prototype-pollution>
-- To decide this case, observe: Hypothesis under test: Prototype pollution requires an untrusted JSON body or query object to reach a sink that merges, extends, clones or deep-assigns it into a server-side object; where user input is only read as a scalar and never merged, no payload can...  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (prototype_pollution.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.sonarsource.com/scripting-outside-the-box-api-client-security-risks-part-1/> · <https://portswigger.net/web-security/prototype-pollution>
-
-## Validation bar (how to prove it)
-
-- A prototype pollution report is validated only when a probe sent in one request changes an object built by a different, later request; a change reproduced only within the payload's own request does not demonstrate prototype pollution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Re-run the read-only baseline three times with no payload in between and confirm the response is byte-identical every time; if the suspected inherited property disappears on the second read, or never appears without the payload in the same request, there is no cross-request state change and the pollution claim is not validated.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.sonarsource.com/scripting-outside-the-box-api-client-security-risks-part-1/> · <https://portswigger.net/web-security/prototype-pollution>
-- Prototype pollution is proved by a property that is visible on an object the test never sent any payload to — a freshly constructed `({})` in the same process returning the injected key — because a successful assignment to the prototype is by definition visible through the whole prototype chain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the visible property is actually an own property of that object (a framework merged the request body into a shared singleton config, a middleware cached the parsed body on the object, or a test harness reused the same object reference), in which case the value is local, not inherited, and must be distinguished by checking the own-property descriptor rather than the value alone.
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/create> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto> · <https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/>
-
-## False-positive rules (when to reject it)
-
-- A JSON body containing __proto__ that round-trips through the attacker's own browser or a client-side merge, with no server-side state change, is NOT server-side prototype pollution and must not be filed as this class.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Send the identical payload from a fresh HTTP client that never loaded the app's JavaScript, then request an unrelated endpoint; if the inherited key appears in that server response the pollution is server-side after all and this fp_rule does not apply to it.
-  - Sources: <https://blog.sonarsource.com/etherpad-code-execution-vulnerabilities/> · <https://portswigger.net/web-security/prototype-pollution>
-- A payload delivered as a JSON request body and parsed with JSON.parse does not pollute the prototype on its own: the parsed object gets `__proto__` as an ordinary own property, so the absence of inherited state on a fresh object is proof the parser was not the vulnerable step.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The rule is wrong when the parsed object is afterwards merged or assigned into another object by a recursive merge or setter-based copy that walks own keys, because at that point the own `__proto__` key is written through the setter and does mutate the prototype; the parser is innocent but the copy is the sink.
-  - Sources: <https://portswigger.net/web-security/prototype-pollution> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/parse> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto>
-- An application that explicitly defines `__proto__` as an own property on one object via Object.defineProperty has not polluted anything: the accessor is shadowed for that object only, and the prototype chain of every other object is unchanged.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the same call is made on `Object.prototype` itself rather than on an instance, or when the application assigns through the accessor on a shared prototype object; those two cases mutate the chain globally and are genuine pollution despite the identical call syntax.
-  - Sources: <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/create> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto> · <https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A prototype pollution report is validated only when a probe sent in one request changes an object built by a different, later request; a change reproduced only within the payload's own request does not demonstrate prototype pollution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://blog.sonarsource.com/scripting-outside-the-box-api-client-security-risks-part-1/> · <https://portswigger.net/web-security/prototype-pollution/server-side>
-- A convincing observation for this class is: The whole list of arguments is reflected in the file /proc/self/cmdline so the first element will be at the beginning.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.auto.t.228bc545) states the full boundary.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution> · <https://portswigger.net/web-security/prototype-pollution>
-- A convincing observation for this class is: This looks like prototype pollution because the payload is textbook and the string __proto__ appears in the request, but the observable effect happens entirely client-side, in the attacker's own session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.fp_rule.client_side_roundtrip_is_not_server_pollution) states the full boundary.
-  - Sources: <https://blog.sonarsource.com/etherpad-code-execution-vulnerabilities/> · <https://portswigger.net/web-security/prototype-pollution>
-- A convincing observation for this class is: arguments is reflected in the file /proc/self/cmdline so the first element will be at the beginning.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.auto.t.b79a541e) states the full boundary.
-  - Sources: <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution> · <https://portswigger.net/web-security/prototype-pollution>
-- Prototype pollution can escalate to remote code execution in server-side Node.js applications: polluted properties are consumed by legitimate code gadgets, and research has demonstrated end-to-end RCE in high-profile applications (NPM CLI, Parse Server, Rocket.Chat) and universal gadgets in core Node.js APIs.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false if the polluted property never reaches a sink/gadget and the application does not process it in an unsafe way, or if the target application has no exploitable gadget chain reaching a code-execution primitive.
-  - Sources: <https://portswigger.net/web-security/prototype-pollution> · <https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov>
-- Prototype pollution causes denial of service and can break authentication or authorization checks: overriding pre-defined prototype attributes such as hasOwnProperty, toString, or valueOf can break code that depends on them, and overriding an attribute with an incompatible type can crash the application.  _(merged 2 duplicate row(s))_
-  - **Disproof:** The claim is false if the application never reads pre-defined prototype attributes in security-sensitive paths, if all objects are created with Object.create(null), or if prototypes are frozen.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://blog.sonarsource.com/blitzjs-prototype-pollution/> · <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution>
-- The evidence that identifies a prototype-pollution vulnerability is the specific merge, deep-assign or setter use on the tainted value, not the input format, because the same JSON body is inert without that sink and a different body format is equally exploitable against it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is false when the vulnerable component itself performs the merge internally on raw bytes — a framework's own body-parsing middleware, an ORM deserialising into a typed model — because there the input format is the entire attack surface and no distinct sink code exists to point at.
-  - Sources: <https://portswigger.net/web-security/prototype-pollution/client-side> · <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/parse> · <https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/>
-
-## Variants
-
-- A prototype pollution variant arrives through JSON input that is recursively merged into an existing object, so a __proto__ key in the JSON payload pollutes the object's prototype rather than the object itself.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so a fresh object after the payload shows no injected property and matches the benign baseline, showing the merge did not assign to the prototype.
-  - Sources: <https://cwe.mitre.org/data/definitions/1321.html> · <https://portswigger.net/web-security/prototype-pollution>
... (truncated)
```

## 2026-12-06 04:19 — 21 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- prototype_pollution@current
+++ prototype_pollution@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 1321 · OWASP A08:2021
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Caller input reaches a property write path that mutates a shared prototype.
@@ -34,6 +34,9 @@
 - Java prototype pollution equivalent: gadget chains via deserialization, reflection, SpEL for RCE  _(merged 1 duplicate row(s))_
   - **Disproof:** Serialization filtering, allowlist classes, disable default typing, use JSON over serialization
   - Sources: <https://bitbucket.org/asomov/snakeyaml/wiki/Security> · <https://docs.oracle.com/javase/9/docs/specs/serialization/filter.html> · <https://github.com/FasterXML/jackson-databind>
+- Node.js RCE: prototype pollution, vm module, child_process, eval, Function constructor, deserialize, electron/require RCE  _(merged 1 duplicate row(s))_
+  - **Disproof:** Freeze Object.prototype, avoid vm/eval/Function, no user input in child_process, validate require paths, contextIsolation
+  - Sources: <local://cve-2017-5941> · <local://electron-rce> · <local://node-deserialization>
 - Python class pollution: __class__.__bases__.__subclasses__ chain for RCE via gadget classes  _(merged 1 duplicate row(s))_
   - **Disproof:** Validate attribute names, allowlist, use __slots__, dataclass with frozen=True, avoid **kwargs on user input
   - Sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://docs.python.org/3/library/dataclasses.html#frozen-instances> · <https://docs.python.org/3/reference/datamodel.html#slots>
```

## 2026-12-06 17:08 — 95 diff lines
- items: 23 (supported 23), FP rules 2, chains 0, state researching
- still missing: chain, skill

```diff
--- prototype_pollution@current
+++ prototype_pollution@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 1321 · OWASP A08:2021
-> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 23 items, 23 supported, 2 FP rules, 0 chains
+> maturity: **researching** — missing: chain, skill
 
 Caller input reaches a property write path that mutates a shared prototype.
 
@@ -25,24 +25,81 @@
 
 ## Techniques (what to change)
 
+- Array.prototype pollution via numeric index manipulation enables prototype pollution through array methods  _(merged 1 duplicate row(s))_
+  - **Disproof:** Array.isArray validation before merge. Object.create(null) for prototype-less objects. Schema validation rejecting numeric keys with __proto__. Frozen Array.prototype.
+  - Sources: <local://array-prototype-pollution> · <local://js-array-pollution> · <local://node-array-pp-rce>
+- Array.prototype pollution via numeric indices enables pollution of array methods (map, filter, forEach) globally  _(merged 1 duplicate row(s))_
+  - **Disproof:** Array.isArray check before merge. Frozen Array.prototype. Schema validation. Object.create(null) for array-like data. Avoid spread/concat with untrusted arrays.
+  - Sources: <local://array-method-pp-impact> · <local://array-proto-vector> · <local://spread-operator-pp>
+- Automated prototype pollution detection via static analysis, dynamic testing, and runtime monitoring  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: validated merges, schema validation, frozen prototypes. Must verify actual pollution occurs and is exploitable.
+  - Sources: <local://dom-invader-pp> · <local://pp-scanner> · <local://semgrep-pp-rules>
+- Client-side prototype pollution chains to XSS via polluted Object.prototype affecting DOM sinks and template engines  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP with strict script-src prevents inline execution. Trusted Types prevent DOM XSS sinks. Object.freeze(Object.prototype) early in load. Template engines with auto-escaping. AngularJS sandbox (deprecated).
+  - Sources: <local://angularjs-pp-bypass> · <local://client-pp-xss> · <local://handlebars-pp>
 - Client-side prototype pollution leading to DOM XSS: polluted Object.prototype properties sink into innerHTML, eval, document.write  _(merged 1 duplicate row(s))_
   - **Disproof:** Object.freeze(Object.prototype), use Map/Object.create(null), schema validation, CSP, sanitize sinks
   - Sources: <https://github.com/BlackFan/client-side-prototype-pollution> · <https://github.com/jquery/jquery/security/advisories/GHSA-xvch-5gv4-9v4h> · <https://github.com/lodash/lodash/wiki/Changelog>
+- Deserialization libraries (node-serialize, unserialize, Java deserialization) can trigger prototype pollution during object reconstruction  _(merged 1 duplicate row(s))_
+  - **Disproof:** Avoid deserialization of untrusted data. Use JSON instead. Signed/encrypted serialization. Deserialization allowlists. Runtime protection (Java Serial Filter, .NET SerializationBinder).
+  - Sources: <local://java-deser-pp> · <local://node-serialize-pp> · <local://python-pickle-pp>
 - Go struct embedding pollution: anonymous field promotion allows method/field override via JSON unmarshal  _(merged 1 duplicate row(s))_
   - **Disproof:** Use explicit fields, avoid anonymous embedding for sensitive data, json:"-" tag, custom UnmarshalJSON
   - Sources: <https://echo.labstack.com/docs/binding> · <https://gin-gonic.com/docs/examples/binding-and-validation/> · <https://go.dev/blog/laws-of-reflection>
+- JSON merge libraries (deepmerge, merge-deep, json-merge) are primary vectors for prototype pollution via __proto__ and constructor.prototype  _(merged 1 duplicate row(s))_
+  - **Disproof:** Library patches (lodash 4.17.21+, deepmerge patched). Prototype guard in merge function. Object.freeze(Object.prototype). Schema validation rejecting prototype keys.
+  - Sources: <local://deepmerge-pp> · <local://jquery-extend-pp> · <local://lodash-merge-patch>
+- JSON schema validation libraries can be bypassed via prototype pollution to skip validation or inject properties  _(merged 1 duplicate row(s))_
+  - **Disproof:** Validator library patches (ajv 8.11.0+, joi 17.6.0+). Frozen Object.prototype before validator init. Schema compilation before user input. Avoid user-controlled schemas.
+  - Sources: <local://ajv-pp> · <local://joi-pp> · <local://zod-pp>
 - Java prototype pollution equivalent: gadget chains via deserialization, reflection, SpEL for RCE  _(merged 1 duplicate row(s))_
   - **Disproof:** Serialization filtering, allowlist classes, disable default typing, use JSON over serialization
   - Sources: <https://bitbucket.org/asomov/snakeyaml/wiki/Security> · <https://docs.oracle.com/javase/9/docs/specs/serialization/filter.html> · <https://github.com/FasterXML/jackson-databind>
 - Node.js RCE: prototype pollution, vm module, child_process, eval, Function constructor, deserialize, electron/require RCE  _(merged 1 duplicate row(s))_
   - **Disproof:** Freeze Object.prototype, avoid vm/eval/Function, no user input in child_process, validate require paths, contextIsolation
   - Sources: <local://cve-2017-5941> · <local://electron-rce> · <local://node-deserialization>
+- Object.prototype pollution in JavaScript allows attackers to inject properties into Object.prototype affecting all objects  _(merged 1 duplicate row(s))_
+  - **Disproof:** Object.freeze(Object.prototype) prevents pollution. Map/Set instead of plain objects. Schema validation rejecting __proto__, constructor, prototype keys. Node.js --disable-proto=delete flag. Lodash >= 4.17.21, jQuery >= 3.4.0 patched.
+  - Sources: <local://npm-prototype-pollution> · <local://owasp-prototype-pollution> · <local://portswigger-prototype-pollution>
+- Prototype pollution gadgets are reusable code patterns that transform pollution into exploit primitives (RCE, XSS, auth bypass)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Library patches (Kibana, parse-server, Meteor). Input validation at framework level. Frozen prototypes. CSP/Trusted Types for client gadgets.
+  - Sources: <local://cve-2019-7609> · <local://parse-server-pp> · <local://pp-gadgets>
 - Python class pollution: __class__.__bases__.__subclasses__ chain for RCE via gadget classes  _(merged 1 duplicate row(s))_
   - **Disproof:** Validate attribute names, allowlist, use __slots__, dataclass with frozen=True, avoid **kwargs on user input
   - Sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://docs.python.org/3/library/dataclasses.html#frozen-instances> · <https://docs.python.org/3/reference/datamodel.html#slots>
 - Server-side prototype pollution RCE in Node.js: pollute Object.prototype to achieve code execution via child_process, require, vm  _(merged 1 duplicate row(s))_
   - **Disproof:** --frozen-intrinsics (Node 20+), Object.freeze(Object.prototype), schema validation, avoid recursive merge
   - Sources: <https://github.com/TehShark/deepmerge/security/advisories/GHSA-2m87-7w5w-8x5q> · <https://github.com/lodash/lodash/wiki/Changelog> · <https://nodejs.org/docs/latest-v20.x/api/cli.html#--frozen-intrinsics>
+- Server-side prototype pollution in Node.js enables RCE via polluted Object.prototype affecting child_process and require  _(merged 1 duplicate row(s))_
+  - **Disproof:** Node.js --disable-proto=delete (v12+). Object.freeze(Object.prototype) at startup. Use Map/Object.create(null) for user data. Validate/deny __proto__, constructor, prototype keys. Lodash >= 4.17.21.
+  - Sources: <local://cve-2021-23337> · <local://nodejs-disable-proto> · <local://nodejs-pp-rce>
+- constructor.prototype pollution bypasses __proto__ filters and affects all instances of a constructor  _(merged 1 duplicate row(s))_
+  - **Disproof:** Filter both __proto__ AND constructor.prototype. Object.freeze(Constructor.prototype) for critical constructors. Object.create(null) for user data. Map/Set instead of plain objects.
+  - Sources: <local://constructor-proto-bypass> · <local://constructor-proto-pp> · <local://nodejs-constructor-pp>
+
+## False-positive rules (when to reject it)
+
+- False positive: Object.prototype frozen at runtime prevents prototype pollution but detection may still flag merge functions  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://early-prototype-freeze> · <local://object-freeze-prototype> · <local://prototype-freeze-detection>
+- False positive: patched merge libraries (lodash >= 4.17.21, deepmerge patched) have built-in prototype guards but scanners may not recognize versions  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://deepmerge-patch> · <local://lodash-proto-guard> · <local://scanner-version-awareness>
+
+## Chaining opportunities
+
+- Prototype pollution causes denial of service via polluted toString, valueOf, constructor breaking core language operations  _(merged 1 duplicate row(s))_
+  - **Disproof:** Frozen Object/Array/Function prototypes. Try-catch around coercion. Type checking before operations. Object.create(null) for critical objects.
+  - Sources: <local://pp-dos> · <local://tostring-pp-dos> · <local://valueof-pp-arithmetic>
+- Prototype pollution chains to RCE in Node.js via child_process, require, and NODE_OPTIONS pollution  _(merged 1 duplicate row(s))_
+  - **Disproof:** Node.js --disable-proto=delete. Frozen Object.prototype. Explicit env in child_process. Require cache integrity. No user input in merge.
+  - Sources: <local://cve-2021-23337-chain> · <local://pp-rce-chain> · <local://require-cache-hijack>
+- Prototype pollution chains to authentication bypass via polluted isAdmin, role, permissions, or session properties  _(merged 1 duplicate row(s))_
+  - **Disproof:** hasOwnProperty checks (not in prototype). Object.prototype.hasOwnProperty.call(obj, prop). Frozen user object prototype. Explicit property checks. Map for user data.
+  - Sources: <local://hasownproperty-defense> · <local://pp-auth-bypass> · <local://session-object-pp>
+- Prototype pollution chains to client-side XSS via template engines, DOM sinks, and AngularJS sandbox bypass  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP script-src. Trusted Types. Frozen Object/Element prototypes. Template auto-escaping. AngularJS deprecated.
+  - Sources: <local://angularjs-sandbox-bypass> · <local://handlebars-template-xss> · <local://pp-xss-chain>
 
 
 ## Hunt procedure
```
