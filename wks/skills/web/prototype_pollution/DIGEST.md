<!-- GENERATED from db/wks.db — do not edit -->
# Prototype Pollution

> surface: `web` · CWE: 1321 · OWASP: A08:2021
> maturity: **researching** — 23 items, 23 supported, 2 FP rules, 0 chains

Caller input reaches a property write path that mutates a shared prototype.

**Aliases:** prototype pollution, pp, object prototype pollution

## Technique

- **Object.prototype pollution in JavaScript allows attackers to inject properties into Object.prototype affecting all objects**  
  `high_confidence` · score 0.89 · disproved by: Object.freeze(Object.prototype) prevents pollution. Map/Set instead of plain objects. Schema validation rejecting __proto__, constructor, prototype keys. Node.js --disable-proto=delete flag. Lodash >= 4.17.21, jQuery >= 3.4.0 patched.
  sources: <local://npm-prototype-pollution> · <local://owasp-prototype-pollution> · <local://portswigger-prototype-pollution>
- **Python class pollution: __class__.__bases__.__subclasses__ chain for RCE via gadget classes**  
  `high_confidence` · score 0.8875 · disproved by: Validate attribute names, allowlist, use __slots__, dataclass with frozen=True, avoid **kwargs on user input
  sources: <https://portswigger.net/web-security/server-side-template-injection> · <https://docs.python.org/3/library/dataclasses.html#frozen-instances> · <https://docs.python.org/3/reference/datamodel.html#slots> · <https://flask.palletsprojects.com/en/stable/security/> · <https://github.com/0xInfection/Class-Pollution> · <local://django-orm-pp> · <local://python-class-pollution> · <local://python-mro-hijack>
- **Client-side prototype pollution leading to DOM XSS: polluted Object.prototype properties sink into innerHTML, eval, document.write**  
  `high_confidence` · score 0.8625 · disproved by: Object.freeze(Object.prototype), use Map/Object.create(null), schema validation, CSP, sanitize sinks
  sources: <https://github.com/BlackFan/client-side-prototype-pollution> · <https://github.com/jquery/jquery/security/advisories/GHSA-xvch-5gv4-9v4h> · <https://github.com/lodash/lodash/wiki/Changelog> · <https://portswigger.net/burp/documentation/desktop/tools/dom-invader> · <https://portswigger.net/web-security/prototype-pollution> · <local://dom-xss-pp> · <local://element-proto-pp> · <local://trusted-types-pp>
- **Client-side prototype pollution chains to XSS via polluted Object.prototype affecting DOM sinks and template engines**  
  `high_confidence` · score 0.8625 · disproved by: CSP with strict script-src prevents inline execution. Trusted Types prevent DOM XSS sinks. Object.freeze(Object.prototype) early in load. Template engines with auto-escaping. AngularJS sandbox (deprecated).
  sources: <local://angularjs-pp-bypass> · <local://client-pp-xss> · <local://handlebars-pp>
- **Server-side prototype pollution in Node.js enables RCE via polluted Object.prototype affecting child_process and require**  
  `high_confidence` · score 0.8625 · disproved by: Node.js --disable-proto=delete (v12+). Object.freeze(Object.prototype) at startup. Use Map/Object.create(null) for user data. Validate/deny __proto__, constructor, prototype keys. Lodash >= 4.17.21.
  sources: <local://cve-2021-23337> · <local://nodejs-disable-proto> · <local://nodejs-pp-rce>
- **Server-side prototype pollution RCE in Node.js: pollute Object.prototype to achieve code execution via child_process, require, vm**  
  `high_confidence` · score 0.8625 · disproved by: --frozen-intrinsics (Node 20+), Object.freeze(Object.prototype), schema validation, avoid recursive merge
  sources: <https://github.com/TehShark/deepmerge/security/advisories/GHSA-2m87-7w5w-8x5q> · <https://github.com/lodash/lodash/wiki/Changelog> · <https://nodejs.org/docs/latest-v20.x/api/cli.html#--frozen-intrinsics> · <https://nodejs.org/en/docs/guides/security/> · <https://security.snyk.io/vuln/SNYK-JS-MERGE-1049488> · <local://cve-2020-8203> · <local://nodejs-disable-proto-flag> · <local://nodejs-rce-pp>
- **Java prototype pollution equivalent: gadget chains via deserialization, reflection, SpEL for RCE**  
  `high_confidence` · score 0.835 · disproved by: Serialization filtering, allowlist classes, disable default typing, use JSON over serialization
  sources: <https://bitbucket.org/asomov/snakeyaml/wiki/Security> · <https://docs.oracle.com/javase/9/docs/specs/serialization/filter.html> · <https://github.com/FasterXML/jackson-databind> · <https://github.com/frohoff/ysoserial> · <https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement> · <local://jackson-poly-deser> · <local://java-gadget-chains> · <local://ysoserial>
- **Node.js RCE: prototype pollution, vm module, child_process, eval, Function constructor, deserialize, electron/require RCE**  
  `high_confidence` · score 0.835 · disproved by: Freeze Object.prototype, avoid vm/eval/Function, no user input in child_process, validate require paths, contextIsolation
  sources: <local://cve-2017-5941> · <local://electron-rce> · <local://node-deserialization> · <local://node-prototype-pollution> · <local://node-vm-module>
- **Deserialization libraries (node-serialize, unserialize, Java deserialization) can trigger prototype pollution during object reconstruction**  
  `high_confidence` · score 0.835 · disproved by: Avoid deserialization of untrusted data. Use JSON instead. Signed/encrypted serialization. Deserialization allowlists. Runtime protection (Java Serial Filter, .NET SerializationBinder).
  sources: <local://java-deser-pp> · <local://node-serialize-pp> · <local://python-pickle-pp>
- **Array.prototype pollution via numeric index manipulation enables prototype pollution through array methods**  
  `high_confidence` · score 0.8265 · disproved by: Array.isArray validation before merge. Object.create(null) for prototype-less objects. Schema validation rejecting numeric keys with __proto__. Frozen Array.prototype.
  sources: <local://array-prototype-pollution> · <local://js-array-pollution> · <local://node-array-pp-rce>
- **Automated prototype pollution detection via static analysis, dynamic testing, and runtime monitoring**  
  `high_confidence` · score 0.8265 · disproved by: False positives: validated merges, schema validation, frozen prototypes. Must verify actual pollution occurs and is exploitable.
  sources: <local://dom-invader-pp> · <local://pp-scanner> · <local://semgrep-pp-rules>
- **Go struct embedding pollution: anonymous field promotion allows method/field override via JSON unmarshal**  
  `high_confidence` · score 0.8265 · disproved by: Use explicit fields, avoid anonymous embedding for sensitive data, json:"-" tag, custom UnmarshalJSON
  sources: <https://echo.labstack.com/docs/binding> · <https://gin-gonic.com/docs/examples/binding-and-validation/> · <https://go.dev/blog/laws-of-reflection> · <https://go.dev/doc/security> · <https://pkg.go.dev/encoding/json#Unmarshal> · <local://go-interface-pollution> · <local://go-reflect-unsafe> · <local://go-struct-embedding>
- **constructor.prototype pollution bypasses __proto__ filters and affects all instances of a constructor**  
  `high_confidence` · score 0.8265 · disproved by: Filter both __proto__ AND constructor.prototype. Object.freeze(Constructor.prototype) for critical constructors. Object.create(null) for user data. Map/Set instead of plain objects.
  sources: <local://constructor-proto-bypass> · <local://constructor-proto-pp> · <local://nodejs-constructor-pp>
- **JSON schema validation libraries can be bypassed via prototype pollution to skip validation or inject properties**  
  `high_confidence` · score 0.8265 · disproved by: Validator library patches (ajv 8.11.0+, joi 17.6.0+). Frozen Object.prototype before validator init. Schema compilation before user input. Avoid user-controlled schemas.
  sources: <local://ajv-pp> · <local://joi-pp> · <local://zod-pp>
- **Array.prototype pollution via numeric indices enables pollution of array methods (map, filter, forEach) globally**  
  `high_confidence` · score 0.799 · disproved by: Array.isArray check before merge. Frozen Array.prototype. Schema validation. Object.create(null) for array-like data. Avoid spread/concat with untrusted arrays.
  sources: <local://array-method-pp-impact> · <local://array-proto-vector> · <local://spread-operator-pp>
- **JSON merge libraries (deepmerge, merge-deep, json-merge) are primary vectors for prototype pollution via __proto__ and constructor.prototype**  
  `high_confidence` · score 0.799 · disproved by: Library patches (lodash 4.17.21+, deepmerge patched). Prototype guard in merge function. Object.freeze(Object.prototype). Schema validation rejecting prototype keys.
  sources: <local://deepmerge-pp> · <local://jquery-extend-pp> · <local://lodash-merge-patch>
- **Prototype pollution gadgets are reusable code patterns that transform pollution into exploit primitives (RCE, XSS, auth bypass)**  
  `high_confidence` · score 0.799 · disproved by: Library patches (Kibana, parse-server, Meteor). Input validation at framework level. Frozen prototypes. CSP/Trusted Types for client gadgets.
  sources: <local://cve-2019-7609> · <local://parse-server-pp> · <local://pp-gadgets>

## Fp Rule

- **False positive: patched merge libraries (lodash >= 4.17.21, deepmerge patched) have built-in prototype guards but scanners may not recognize versions**  
  `high_confidence` · score 0.782 · disproved by: N/A - false positive rule.
  sources: <local://deepmerge-patch> · <local://lodash-proto-guard> · <local://scanner-version-awareness>
- **False positive: Object.prototype frozen at runtime prevents prototype pollution but detection may still flag merge functions**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://early-prototype-freeze> · <local://object-freeze-prototype> · <local://prototype-freeze-detection>

## Chain Link

- **Prototype pollution chains to authentication bypass via polluted isAdmin, role, permissions, or session properties**  
  `high_confidence` · score 0.8625 · disproved by: hasOwnProperty checks (not in prototype). Object.prototype.hasOwnProperty.call(obj, prop). Frozen user object prototype. Explicit property checks. Map for user data.
  sources: <local://hasownproperty-defense> · <local://pp-auth-bypass> · <local://session-object-pp>
- **Prototype pollution chains to RCE in Node.js via child_process, require, and NODE_OPTIONS pollution**  
  `high_confidence` · score 0.835 · disproved by: Node.js --disable-proto=delete. Frozen Object.prototype. Explicit env in child_process. Require cache integrity. No user input in merge.
  sources: <local://cve-2021-23337-chain> · <local://pp-rce-chain> · <local://require-cache-hijack>
- **Prototype pollution chains to client-side XSS via template engines, DOM sinks, and AngularJS sandbox bypass**  
  `high_confidence` · score 0.835 · disproved by: CSP script-src. Trusted Types. Frozen Object/Element prototypes. Template auto-escaping. AngularJS deprecated.
  sources: <local://angularjs-sandbox-bypass> · <local://handlebars-template-xss> · <local://pp-xss-chain>
- **Prototype pollution causes denial of service via polluted toString, valueOf, constructor breaking core language operations**  
  `high_confidence` · score 0.8265 · disproved by: Frozen Object/Array/Function prototypes. Try-catch around coercion. Type checking before operations. Object.create(null) for critical objects.
  sources: <local://pp-dos> · <local://tostring-pp-dos> · <local://valueof-pp-arithmetic>

## Known gaps

Not yet satisfied: `chain`, `skill`
