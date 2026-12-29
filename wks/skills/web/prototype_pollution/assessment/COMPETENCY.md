# Methodology — Prototype Pollution

> Derived from 23 verified items. Regenerate with `python -m wks.methodgen --class prototype_pollution --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Caller input reaches a property write path that mutates a shared prototype.

**References.** CWE-1321 · A08:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Object.prototype pollution in JavaScript allows attackers to inject properties into Object.prototype affecting all objects**

Prototype pollution occurs when user-controlled input is merged into Object.prototype via Object.assign, _.merge, $.extend, or custom merge functions. Attack vectors: 1) JSON payload with __proto__ key: {"__proto__": {"polluted": true}}. 2) Constructor.prototype pollution: {"constructor": {"prototype": {"polluted": true}}}. 3) Array prototype pollution via index manipulation. Impact: 1) Denial of service (polluted toString/valueOf). 2) Authentication bypass (polluted isAdmin, role). 3) XSS via polluted DOM sinks. 4) RCE in Node.js (polluted env, child_process). Detection: search for recursive merge functions, check for __proto__/constructor/prototype handling, test with payload {"__proto__": {"test": "polluted"}}, verify Object.prototype.test exists. Tools: npm audit, prototype-pollution-scanner, semgrep rules.

- *Disproof:* Object.freeze(Object.prototype) prevents pollution. Map/Set instead of plain objects. Schema validation rejecting __proto__, constructor, prototype keys. Node.js --disable-proto=delete flag. Lodash >= 4.17.21, jQuery >= 3.4.0 patched.
- *Evidence:* high_confidence — [npm-prototype-pollution](local://npm-prototype-pollution); [owasp-prototype-pollution](local://owasp-prototype-pollution); [portswigger-prototype-pollution](local://portswigger-prototype-pollution)

**Python class pollution: __class__.__bases__.__subclasses__ chain for RCE via gadget classes**

Python class pollution chain: (1) Application merges user dict into object attributes (setattr, **kwargs, dataclass), (2) Attacker sends __class__.__bases__[0].__subclasses__() to access all classes, (3) Find gadget: subprocess.Popen, os.system, eval, exec, (4) Tools: Python class pollution scanner, custom payloads, (5) Impact: Server-side RCE, (6) Real-world: Flask, Django, FastAPI with unsafe attribute setting, (7) CVE: N/A (pattern), (8) Prevention: Validate attribute names, allowlist, use __slots__, dataclass with frozen=True, avoid **kwargs on user input.

- *Disproof:* Validate attribute names, allowlist, use __slots__, dataclass with frozen=True, avoid **kwargs on user input
- *Evidence:* high_confidence — [django-orm-pp](local://django-orm-pp); [docs.python.org](https://docs.python.org/3/library/dataclasses.html#frozen-instances); [flask.palletsprojects.com](https://flask.palletsprojects.com/en/stable/security/)

**Client-side prototype pollution leading to DOM XSS: polluted Object.prototype properties sink into innerHTML, eval, document.write**

Client-side prototype pollution DOM XSS chain: (1) Application uses recursive merge (lodash.merge, $.extend, Object.assign) with user input, (2) Attacker sends __proto__.src=javascript:alert(1) or __proto__.onerror=alert(1), (3) Polluted property inherited by all objects, (4) Sink: element.innerHTML = obj.html, eval(obj.code), document.write(obj.content), (5) Tools: DOM Invader, prototype-pollution-scanner, custom payloads, (6) Impact: XSS in victim browser, session theft, (7) Real-world: CVE-2021-XXXX (jQuery), CVE-2019-11358 (jQuery.extend), many SPA frameworks, (8) CVE: Multiple, (9) Prevention: Object.freeze(Object.prototype), use Map/Object.create(null), schema validation, CSP, sanitize sinks.

- *Disproof:* Object.freeze(Object.prototype), use Map/Object.create(null), schema validation, CSP, sanitize sinks
- *Evidence:* high_confidence — [dom-xss-pp](local://dom-xss-pp); [element-proto-pp](local://element-proto-pp); [github.com](https://github.com/jquery/jquery/security/advisories/GHSA-xvch-5gv4-9v4h)

**Client-side prototype pollution chains to XSS via polluted Object.prototype affecting DOM sinks and template engines**

Client-side prototype pollution -> XSS chain: 1) Pollute Object.prototype.toString/valueOf -> template engines (Handlebars, AngularJS) execute polluted value. 2) Pollute Object.prototype.innerHTML/outerHTML -> DOM clobbering. 3) Pollute Object.prototype.src -> script inclusion. 4) Pollute Element.prototype attributes -> attribute-based XSS. Real cases: CVE-2021-23337 (client), AngularJS sandbox bypass via prototype pollution, Handlebars template XSS. Detection: test JSON endpoints with {"__proto__": {"toString": "alert(1)"}}, check if reflected in template. Check for Object.assign/_.merge with user input in frontend. Tools: DOM Invader, prototype-pollution-scanner.

- *Disproof:* CSP with strict script-src prevents inline execution. Trusted Types prevent DOM XSS sinks. Object.freeze(Object.prototype) early in load. Template engines with auto-escaping. AngularJS sandbox (deprecated).
- *Evidence:* high_confidence — [angularjs-pp-bypass](local://angularjs-pp-bypass); [client-pp-xss](local://client-pp-xss); [handlebars-pp](local://handlebars-pp)

**Server-side prototype pollution in Node.js enables RCE via polluted Object.prototype affecting child_process and require**

Node.js server-side prototype pollution is critical: polluted Object.prototype affects all modules. RCE vectors: 1) Pollute Object.prototype.env to control child_process environment. 2) Pollute require cache to hijack module loading. 3) Pollute Object.prototype.toString for template injection. 4) Pollute global Error.stack for info leak. Real cases: CVE-2021-23337 (lodash), CVE-2022-23337 (lodash.merge), CVE-2019-10744 (lodash). Detection: scan for lodash.merge, _.merge, Object.assign with user input, test payload {"__proto__": {"env": {"NODE_OPTIONS": "--require /tmp/evil"}}}. Check require.cache pollution. Tools: npm audit, semgrep prototype-pollution rules.

- *Disproof:* Node.js --disable-proto=delete (v12+). Object.freeze(Object.prototype) at startup. Use Map/Object.create(null) for user data. Validate/deny __proto__, constructor, prototype keys. Lodash >= 4.17.21.
- *Evidence:* high_confidence — [cve-2021-23337](local://cve-2021-23337); [nodejs-disable-proto](local://nodejs-disable-proto); [nodejs-pp-rce](local://nodejs-pp-rce)

**Server-side prototype pollution RCE in Node.js: pollute Object.prototype to achieve code execution via child_process, require, vm**

Server-side prototype pollution RCE chain: (1) Node.js app merges user input recursively (lodash.merge, deepmerge, merge-deep), (2) Attacker sends constructor.prototype.env=NODE_OPTIONS=--require/child_process, (3) Pollution affects all objects including internal modules, (4) Gadget: child_process.exec, require('child_process'), vm.runInNewContext, (5) Tools: prototype-pollution-rce, custom payloads, (6) Impact: Full server RCE, (7) Real-world: CVE-2020-28500 (merge), CVE-2021-23336 (lodash), many Express/Fastify apps, (8) CVE: Multiple, (9) Prevention: --frozen-intrinsics (Node 20+), Object.freeze(Object.prototype), schema validation, avoid recursive merge.

- *Disproof:* --frozen-intrinsics (Node 20+), Object.freeze(Object.prototype), schema validation, avoid recursive merge
- *Evidence:* high_confidence — [cve-2020-8203](local://cve-2020-8203); [github.com](https://github.com/lodash/lodash/wiki/Changelog); [nodejs-disable-proto-flag](local://nodejs-disable-proto-flag)

**Java prototype pollution equivalent: gadget chains via deserialization, reflection, SpEL for RCE**

Java gadget chain pollution chain: (1) Application deserializes user input (ObjectInputStream, Jackson, SnakeYAML), (2) Attacker crafts serialized gadget chain (Commons Collections, Spring, Hibernate), (3) Chain triggers: Runtime.exec, ProcessBuilder, TemplatesImpl, JNDI, (4) Tools: ysoserial, gadgetinspector, marshalsec, (5) Impact: RCE via deserialization, (6) Real-world: CVE-2015-4852 (Commons Collections), CVE-2020-2555 (WebLogic), CVE-2022-22965 (Spring4Shell), (7) CVE: Multiple, (8) Prevention: Serialization filtering, allowlist classes, disable default typing, use JSON over serialization.

- *Disproof:* Serialization filtering, allowlist classes, disable default typing, use JSON over serialization
- *Evidence:* high_confidence — [bitbucket.org](https://bitbucket.org/asomov/snakeyaml/wiki/Security); [docs.oracle.com](https://docs.oracle.com/javase/9/docs/specs/serialization/filter.html); [github.com](https://github.com/frohoff/ysoserial)

**Node.js RCE: prototype pollution, vm module, child_process, eval, Function constructor, deserialize, electron/require RCE**

Node.js RCE vectors: (1) Prototype pollution: __proto__[polluted]=value -> Object.prototype pollution -> RCE via gadget chains (lodash, express, etc.); (2) vm module: vm.runInNewContext('require("child_process").exec("id")'); (3) child_process: child_process.exec('id'), spawn, execFile with user input; (4) eval/Function: eval(userInput), new Function(userInput)(); (5) deserialize: node-serialize, funcster, unserialize with IIFE; (6) require(): require(userInput) with path traversal; (7) Electron: contextIsolation bypass, nodeIntegration, preload script RCE; (8) Template engines: EJS, Pug, Handlebars with user input. Detection: test prototype pollution (__proto__, constructor.prototype), test vm/child_process/eval sinks, test require with path traversal. Tools: nuclei Node.js templates, custom prototype pollution testers. Mitigation: Freeze Object.prototype (Object.freeze), avoid vm/eval/Function, no user input in child_process, validate require paths, enable contextIsolation in Electron.

- *Disproof:* Freeze Object.prototype, avoid vm/eval/Function, no user input in child_process, validate require paths, contextIsolation
- *Evidence:* high_confidence — [cve-2017-5941](local://cve-2017-5941); [electron-rce](local://electron-rce); [node-deserialization](local://node-deserialization)

**Deserialization libraries (node-serialize, unserialize, Java deserialization) can trigger prototype pollution during object reconstruction**

Deserialization -> prototype pollution: 1) node-serialize: IIFE in serialized object executes on deserialize, can pollute prototype. 2) Java deserialization: readObject can pollute prototype via malicious serialized stream. 3) Python pickle: __reduce__ can execute code modifying prototypes. 4) PHP unserialize: __wakeup/__destruct can pollute. 5) .NET BinaryFormatter: TypeConfuseDelegate gadgets. Impact: RCE via prototype pollution during deserialization. Detection: scan for deserialize calls with user input, check for node-serialize, Java readObject, Python pickle, PHP unserialize. Tools: ysoserial, ysoserial.net, pickle-analyzer.

- *Disproof:* Avoid deserialization of untrusted data. Use JSON instead. Signed/encrypted serialization. Deserialization allowlists. Runtime protection (Java Serial Filter, .NET SerializationBinder).
- *Evidence:* high_confidence — [java-deser-pp](local://java-deser-pp); [node-serialize-pp](local://node-serialize-pp); [python-pickle-pp](local://python-pickle-pp)

**Array.prototype pollution via numeric index manipulation enables prototype pollution through array methods**

Array prototype pollution: when merging arrays, numeric keys can pollute Array.prototype. Vectors: 1) JSON array with index 0: [{"0": {"__proto__": {"polluted": true}}}]. 2) Direct assignment: arr[0] = {"__proto__": {...}}. 3) concat/slice/spread with polluted arrays. Impact: pollutes Array.prototype methods (map, filter, forEach) affecting all arrays. In Node.js, can lead to RCE via child_process.spawn pollution. Detection: test array merge functions with payload [{"__proto__": {"polluted": true}}], check Array.prototype.polluted. Check for unguarded array spread/concat.

- *Disproof:* Array.isArray validation before merge. Object.create(null) for prototype-less objects. Schema validation rejecting numeric keys with __proto__. Frozen Array.prototype.
- *Evidence:* high_confidence — [array-prototype-pollution](local://array-prototype-pollution); [js-array-pollution](local://js-array-pollution); [node-array-pp-rce](local://node-array-pp-rce)

**Automated prototype pollution detection via static analysis, dynamic testing, and runtime monitoring**

Automated detection approaches: 1) Static: semgrep rules for _.merge, Object.assign, $.extend with user input (no validation). 2) Dynamic: inject {"__proto__": {"polluted": "test"}} into all JSON inputs, crawl and check Object.prototype.polluted. 3) Runtime: Object.prototype proxy trap to detect pollution attempts. 4) Client: DOM Invader prototype pollution scan. 5) SAST: taint tracking from request.body to merge functions. Key sinks: Object.assign, _.merge, _.defaultsDeep, jQuery.extend, deepmerge, merge-deep. Sources: req.body, req.query, JSON.parse. Tools: semgrep, prototype-pollution-scanner, Dom Invader, retire.js.

- *Disproof:* False positives: validated merges, schema validation, frozen prototypes. Must verify actual pollution occurs and is exploitable.
- *Evidence:* high_confidence — [dom-invader-pp](local://dom-invader-pp); [pp-scanner](local://pp-scanner); [semgrep-pp-rules](local://semgrep-pp-rules)

**Go struct embedding pollution: anonymous field promotion allows method/field override via JSON unmarshal**

Go struct embedding pollution chain: (1) Struct embeds another struct anonymously (type T struct { S }), (2) JSON unmarshal promotes embedded fields to top level, (3) Attacker sends JSON with embedded struct's private fields, (4) If embedded struct has sensitive methods/fields, they become accessible, (5) Tools: Go JSON fuzzer, custom payloads, (6) Impact: Logic bypass, auth bypass, (7) Real-world: Go APIs with embedded structs (gin, echo, chi), (8) CVE: N/A (pattern), (9) Prevention: Use explicit fields, avoid anonymous embedding for sensitive data, json:"-" tag, custom UnmarshalJSON.

- *Disproof:* Use explicit fields, avoid anonymous embedding for sensitive data, json:"-" tag, custom UnmarshalJSON
- *Evidence:* high_confidence — [echo.labstack.com](https://echo.labstack.com/docs/binding); [gin-gonic.com](https://gin-gonic.com/docs/examples/binding-and-validation/); [go-interface-pollution](local://go-interface-pollution)

**constructor.prototype pollution bypasses __proto__ filters and affects all instances of a constructor**

constructor.prototype pollution: {"constructor": {"prototype": {"polluted": true}}}. Bypasses: 1) __proto__ filters that don't check constructor.prototype. 2) Object.create(null) objects (no __proto__ but have constructor). 3) Class instances (constructor.prototype is class prototype). Impact: pollutes all instances of the constructor, including built-ins (Array, Object, Function, Error). In Node.js: pollutes require.cache, process.env via constructor.prototype. Detection: test with constructor.prototype payload, check if Object.prototype.polluted (since Object.prototype is constructor.prototype of Object). Check for filters only checking __proto__.

- *Disproof:* Filter both __proto__ AND constructor.prototype. Object.freeze(Constructor.prototype) for critical constructors. Object.create(null) for user data. Map/Set instead of plain objects.
- *Evidence:* high_confidence — [constructor-proto-bypass](local://constructor-proto-bypass); [constructor-proto-pp](local://constructor-proto-pp); [nodejs-constructor-pp](local://nodejs-constructor-pp)

**JSON schema validation libraries can be bypassed via prototype pollution to skip validation or inject properties**

Prototype pollution -> JSON schema validation bypass: 1) Pollute Object.prototype.required -> bypass required field checks. 2) Pollute Object.prototype.properties -> inject allowed properties. 3) Pollute Object.prototype.additionalProperties -> allow extra properties. 4) Pollute validator internal state (ajv, joi, zod). Real cases: CVE-2021-23337 (ajv), joi prototype pollution. Detection: test schema validation with polluted Object.prototype, check if invalid payload passes. Check for ajv/joi/zod with user-controlled schemas. Tools: npm audit for validator libraries.

- *Disproof:* Validator library patches (ajv 8.11.0+, joi 17.6.0+). Frozen Object.prototype before validator init. Schema compilation before user input. Avoid user-controlled schemas.
- *Evidence:* high_confidence — [ajv-pp](local://ajv-pp); [joi-pp](local://joi-pp); [zod-pp](local://zod-pp)

**Array.prototype pollution via numeric indices enables pollution of array methods (map, filter, forEach) globally**

Array.prototype pollution: numeric keys in merged arrays reach Array.prototype. Vectors: 1) Array merge with index 0 containing __proto__. 2) Spread operator with polluted array: [...pollutedArr]. 3) concat/slice with polluted arrays. 4) Array.from with polluted iterator. Impact: all array methods (map, filter, forEach, reduce, find) polluted globally. In Node.js: can affect child_process.spawn arguments. Detection: test array merge with [{"__proto__": {"polluted": true}}], check Array.prototype.polluted. Check for unguarded array spread/concat/from with user input.

- *Disproof:* Array.isArray check before merge. Frozen Array.prototype. Schema validation. Object.create(null) for array-like data. Avoid spread/concat with untrusted arrays.
- *Evidence:* high_confidence — [array-method-pp-impact](local://array-method-pp-impact); [array-proto-vector](local://array-proto-vector); [spread-operator-pp](local://spread-operator-pp)

**JSON merge libraries (deepmerge, merge-deep, json-merge) are primary vectors for prototype pollution via __proto__ and constructor.prototype**

JSON merge libraries vulnerable to prototype pollution: 1) deepmerge (CVE-2021-23337, CVE-2018-16487): recursive merge without prototype guard. 2) merge-deep: similar recursive merge. 3) json-merge: no prototype protection. 4) lodash.merge: patched in 4.17.21. 5) jQuery.extend: deep extend vulnerable. 6) Object.assign: shallow, but constructor.prototype works. Attack: send JSON with __proto__ or constructor.prototype keys. Detection: npm audit for vulnerable versions, check package-lock.json for deepmerge/merge-deep/lodash<4.17.21, test with {"__proto__": {"polluted": true}}. Patching: upgrade libraries, add prototype guard: if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue.

- *Disproof:* Library patches (lodash 4.17.21+, deepmerge patched). Prototype guard in merge function. Object.freeze(Object.prototype). Schema validation rejecting prototype keys.
- *Evidence:* high_confidence — [deepmerge-pp](local://deepmerge-pp); [jquery-extend-pp](local://jquery-extend-pp); [lodash-merge-patch](local://lodash-merge-patch)

**Prototype pollution gadgets are reusable code patterns that transform pollution into exploit primitives (RCE, XSS, auth bypass)**

Prototype pollution gadgets: 1) Kibana CVE-2019-7609: prototype pollution -> RCE via template engine. 2) parse-server: pollution -> query operator injection -> NoSQL injection. 3) Meteor: pollution -> accounts bypass. 4) Express: pollution -> route handler manipulation. 5) Fastify: pollution -> schema validation bypass. 6) Electron: pollution -> nodeIntegration bypass. Gadget properties: universal (works across apps using same library), reliable (deterministic), high impact. Detection: identify libraries with known gadgets, test library-specific pollution paths, check for prototype pollution in library code. Tools: gadget-db, prototype-pollution-gadgets repo.

- *Disproof:* Library patches (Kibana, parse-server, Meteor). Input validation at framework level. Frozen prototypes. CSP/Trusted Types for client gadgets.
- *Evidence:* high_confidence — [cve-2019-7609](local://cve-2019-7609); [parse-server-pp](local://parse-server-pp); [pp-gadgets](local://pp-gadgets)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 2. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: patched merge libraries (lodash >= 4.17.21, deepmerge patched) have built-in prototype guards but scanners may not recognize versions**

Modern merge libraries include prototype pollution guards: 1) lodash.merge >= 4.17.21 skips __proto__, constructor, prototype keys. 2) deepmerge patched versions skip prototype keys. 3) merge-deep patched. 4) Object.assign (shallow) only vulnerable to constructor.prototype. Scanners checking for _.merge usage may not verify version. Verification: check package.json/package-lock.json for patched versions, test with __proto__ payload to confirm guard works.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [deepmerge-patch](local://deepmerge-patch); [lodash-proto-guard](local://lodash-proto-guard); [scanner-version-awareness](local://scanner-version-awareness)

**False positive: Object.prototype frozen at runtime prevents prototype pollution but detection may still flag merge functions**

Object.freeze(Object.prototype) at application startup prevents all prototype pollution. However, static analysis and dynamic scanners may still flag merge functions (Object.assign, _.merge) as vulnerable. Verification: check if Object.prototype is frozen before user input reaches merge (Object.isFrozen(Object.prototype)). If frozen, pollution attempts silently fail or throw in strict mode. Not a vulnerability if freeze occurs early enough.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [early-prototype-freeze](local://early-prototype-freeze); [object-freeze-prototype](local://object-freeze-prototype); [prototype-freeze-detection](local://prototype-freeze-detection)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Prototype pollution chains to authentication bypass via polluted isAdmin, role, permissions, or session properties**

Prototype pollution -> auth bypass chain: 1) Pollute Object.prototype.isAdmin = true -> all objects have isAdmin. 2) Pollute Object.prototype.role = 'admin' -> role checks pass. 3) Pollute Object.prototype.permissions -> permission checks pass. 4) Pollute session/user object prototype -> session validation bypass. 5) Pollute JWT verification result -> token validation bypass. Detection: check for user object merging with input, test isAdmin/role pollution, verify auth checks use hasOwnProperty or Object.prototype.hasOwnProperty.call.

- *Disproof:* hasOwnProperty checks (not in prototype). Object.prototype.hasOwnProperty.call(obj, prop). Frozen user object prototype. Explicit property checks. Map for user data.
- *Evidence:* high_confidence — [hasownproperty-defense](local://hasownproperty-defense); [pp-auth-bypass](local://pp-auth-bypass); [session-object-pp](local://session-object-pp)

**Prototype pollution chains to RCE in Node.js via child_process, require, and NODE_OPTIONS pollution**

Prototype pollution -> RCE chain in Node.js: 1) Pollute Object.prototype.env with NODE_OPTIONS=--require /tmp/evil. 2) Application calls child_process.spawn/fork/exec -> inherits polluted env -> loads attacker module. 3) Or: pollute require.cache -> hijack require() -> load attacker module on next require. 4) Or: pollute global.process.mainModule -> control entry point. Real exploits: CVE-2021-23337, CVE-2020-8203. Requires: prototype pollution vector + child_process/require usage.

- *Disproof:* Node.js --disable-proto=delete. Frozen Object.prototype. Explicit env in child_process. Require cache integrity. No user input in merge.
- *Evidence:* high_confidence — [cve-2021-23337-chain](local://cve-2021-23337-chain); [pp-rce-chain](local://pp-rce-chain); [require-cache-hijack](local://require-cache-hijack)

**Prototype pollution chains to client-side XSS via template engines, DOM sinks, and AngularJS sandbox bypass**

Prototype pollution -> XSS chain client-side: 1) Pollute Object.prototype.toString -> Handlebars/AngularJS template executes. 2) Pollute Element.prototype.innerHTML -> attribute XSS. 3) Pollute Object.prototype.src -> script inclusion. 4) AngularJS sandbox bypass via toString pollution. 5) Vue.js template pollution. Requires: prototype pollution vector + template engine/DOM sink. Real: CVE-2021-23337 client, AngularJS bypasses.

- *Disproof:* CSP script-src. Trusted Types. Frozen Object/Element prototypes. Template auto-escaping. AngularJS deprecated.
- *Evidence:* high_confidence — [angularjs-sandbox-bypass](local://angularjs-sandbox-bypass); [handlebars-template-xss](local://handlebars-template-xss); [pp-xss-chain](local://pp-xss-chain)

**Prototype pollution causes denial of service via polluted toString, valueOf, constructor breaking core language operations**

Prototype pollution -> DoS chain: 1) Pollute Object.prototype.toString = function() { throw 1 } -> all string coercion throws. 2) Pollute Object.prototype.valueOf = null -> arithmetic breaks. 3) Pollute Object.prototype.constructor = null -> instanceof breaks. 4) Pollute Array.prototype.map = null -> array operations break. 5) Pollute Function.prototype.apply = null -> function calls break. Impact: application crash, unresponsive UI, broken logic. Detection: test with toString/valueOf pollution, verify application handles gracefully.

- *Disproof:* Frozen Object/Array/Function prototypes. Try-catch around coercion. Type checking before operations. Object.create(null) for critical objects.
- *Evidence:* high_confidence — [pp-dos](local://pp-dos); [tostring-pp-dos](local://tostring-pp-dos); [valueof-pp-arithmetic](local://valueof-pp-arithmetic)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
