<!-- GENERATED from db/wks.db — do not edit -->
# Prototype Pollution

## Definition

Caller input reaches a property write path that mutates a shared prototype.

- **CWE:** 1321
- **OWASP:** A08:2021
- **Surface:** web
- **Aliases:** ["prototype pollution", "pp", "object prototype pollution"]

Canonical home for `prototype_pollution`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**Prototype pollution is a JavaScript vulnerability that enables an attacker to add arbitrary properties to global object prototypes, which may then be inherited by user-defined objects.**

The vulnerability arises when a JavaScript function recursively merges an object containing user-controllable properties into an existing object without first sanitizing the keys. Due to the special meaning of __proto__ in JavaScript, the merge can assign nested properties to the object's prototype instead of the target object; the merge may use targetObject.__proto__.evilProperty = 'payload', which, when the target uses the default Object.prototype, leaves every object in the runtime inheriting the injected property. Any prototype can be polluted, but the built-in global Object.prototype is the most common target. The pollution applies to both client-side JavaScript and server-side Node.js runtimes. Exploitation depends on a sink (a function or DOM element that executes code) and a gadget (an attacker-controllable property passed to that sink). Key components: a prototype pollution source (URL query/fragment, JSON input, web messages) and a sink/gadget combination that turns the polluted property into code execution. Since prototype pollution is often unexploitable as a standalone vulnerability, it is usually chained with other vulnerabilities (e.g., client-side -> DOM XSS; server-side -> RCE).

*Disproof:* The claim is false if the application rejects or recursively sanitizes '__proto__', 'constructor', and 'prototype' keys before merging, if untrusted input is never merged into shared objects, or if targets use Object.create(null) with frozen prototypes so that no object inherits from Object.prototype.

**A deserializer that applies assignments addressed by a caller-supplied path string is prototype-pollutable even when the path is validated as a string, because the destination path may itself contain __proto__ or constructor.prototype segments.**

Two distinct conditions must both hold: the attacker controls the assignment destination path AND controls the value assigned there. Sonar's superjson case in Blitz.js is the canonical shape: referentialEqualities carried a mapping such as "brands.0": ["products.0.brand"], and because the path of the assignment's destination can contain any property names, this introduces a Prototype Pollution vulnerability; the path __proto__.x sets x on Object.prototype to a value the attacker also controls. To test: send a deserialization payload whose referential-equality/metadata destination path is __proto__.<key> and whose source is a field you control, then probe a second request for <key> on a fresh object. If the sink rejects the path outright, or the path is fixed to numeric indices only, the prerequisite is absent.

*Disproof:* Send the same payload with the destination path rewritten to a benign key such as user.name; if the destination path is validated against a pattern that excludes __proto__ and constructor, or the assignment is performed with a key that cannot address a prototype, then caller-controlled path addressing does not exist here and the claim is false.

**Prototype pollution requires an untrusted JSON body or query object to reach a sink that merges, extends, clones or deep-assigns it into a server-side object; where user input is only read as a scalar and never merged, no payload can pollute Object.prototype.**

Hunt for the sink, not the payload. Look for endpoints whose handler passes a request-body object (req.body, ctx.request.body, the parsed JSON of an RPC call) into Object.assign, a spread into an options object, lodash.merge / _.extend / deepmerge, or a custom deserializer that walks a caller-supplied path string and performs assignments. Test: send a body whose keys are absent from the app's own schema and observe whether the response reflects an extra property or an altered default. Sonar's Blitz.js research frames the condition exactly this way: pollution arises when user-controlled input is merged into objects without sufficient sanitization, and frameworks that handle user input through object merging or deep cloning operations are the ones that are susceptible. A request rejected by schema validation, or whose body is only ever read field-by-field as a string, is a dead end for this class.

*Disproof:* Post {"__proto__":{"polluted":"yes"}} and then, in a SEPARATE request to an unrelated endpoint, read the value back on a fresh object: if ({}).polluted is undefined and no observable behaviour anywhere changes, there is no reachable merge sink and the prerequisite claim is false for that endpoint.

## Attack Surface

Surface: **web**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**Observable signals that a source is pollutable: sending crafted input (query/fragment with __proto__[prop], JSON with an '__proto__' key, or a web message) and observing Object.prototype in the browser console gain a new property; on the server, the same input should not change Object.prototype, so a comparison of object graphs or a forced prototype-key resolution confirms the vector.**

Manual detection: (1) try injecting an arbitrary property via the query string, URL fragment, and any JSON input (e.g., ?__proto__[foo]=bar); (2) in the browser console, check Object.prototype.foo - 'bar' means pollution worked, undefined means it did not; (3) if the first technique fails, try dot notation versus bracket notation and different serialization variants. For server-side apps, review source for recursive merge/extend(true)/merge/mergeWith calls that reach request data, and for code that reads prototype attributes (hasOwnProperty, toString) in security checks. Runtime confirmation: send the crafted input to the application, then compare a fresh object's prototype properties before and after; a polluted Object.prototype shows the injected key.

*Disproof:* The claim is false if the application never merges untrusted input into shared objects, if all merges are schema-validated, or if the target uses Object.create(null).

**After a request carrying a __proto__ key, a later request that never repeats the payload shows an inherited property the application never set, which indicates real prototype pollution rather than a rejected input.**

The signal is state that outlives the payload. Because an object inherits everything from its prototype, a polluted key becomes visible on objects created later, in code that never saw the attacker's request; Sonar describes this as setting a new property on the Object prototype so that all argument objects have that new property, changing the program's behavior. Practical probe: (1) baseline GET /api/ping and note the exact JSON; (2) POST the pollution payload to any endpoint on the same origin; (3) repeat the baseline GET with no cookie change and diff. A changed default, an extra key in an unrelated response, or a behaviour switch in a handler you did not target is the signal. Use a property name no legitimate default could produce, and confirm it survives a fresh session and a different worker process, otherwise it is per-request state.

*Disproof:* If the extra property is visible only in the response to the payload request itself, disappears on the next request, and never appears on an object the application builds independently, then the payload was accepted as ordinary data and nothing was written to Object.prototype: the signal is per-request echo, not pollution.

**Prototype pollution causes denial of service and can break authentication or authorization checks: overriding pre-defined prototype attributes such as hasOwnProperty, toString, or valueOf can break code that depends on them, and overriding an attribute with an incompatible type can crash the application.**

Per CWE-1321, an attacker can inject attributes that are used in other components by adding or modifying attributes of an object prototype; this creates attributes that exist on every object, or replaces critical attributes with malicious ones. Code that checks 'if (user.hasOwnProperty('role'))' or expects Object.prototype.toString to be the default function will behave differently once the prototype is polluted, enabling both availability and confidentiality impacts. An attacker can also override existing attributes with ones of incompatible type, which may lead to a crash (DoS: crash, exit, or restart). The consequences are context-dependent: pollution is frequently unexploitable alone and becomes critical when chained with sinks/gadgets.

*Disproof:* The claim is false if the application never reads pre-defined prototype attributes in security-sensitive paths, if all objects are created with Object.create(null), or if prototypes are frozen.

**Prototype pollution can escalate to remote code execution in server-side Node.js applications: polluted properties are consumed by legitimate code gadgets, and research has demonstrated end-to-end RCE in high-profile applications (NPM CLI, Parse Server, Rocket.Chat) and universal gadgets in core Node.js APIs.**

While prototype pollution is often unexploitable as a standalone vulnerability, it lets an attacker control properties that would otherwise be inaccessible; if the application subsequently handles an attacker-controlled property in an unsafe way, it can be chained with other vulnerabilities. On the server side, prototype pollution can even result in remote code execution. The paper Silent Spring (USENIX Security 2023) demonstrates the problem holistically: a multi-staged framework (multi-label static taint analysis plus hybrid universal-gadget detection) finds 11 universal gadgets in core Node.js APIs, and the authors manually exploit eight RCE vulnerabilities in three high-profile applications. This is the strongest real-world evidence that prototype pollution is not merely a data-integrity issue.

*Disproof:* The claim is false if the polluted property never reaches a sink/gadget and the application does not process it in an unsafe way, or if the target application has no exploitable gadget chain reaching a code-execution primitive.

**Prototype pollution causes denial of service and can break authentication or authorization checks: overriding pre-defined prototype attributes such as hasOwnProperty, toString, or valueOf can break code that depends on them, and overriding an attribute with an incompatible type can crash the application.**

Per CWE-1321, an attacker can inject attributes that are used in other components by adding or modifying attributes of an object prototype; this creates attributes that exist on every object, or replaces critical attributes with malicious ones. Code that checks 'if (user.hasOwnProperty('role'))' or expects Object.prototype.toString to be the default function will behave differently once the prototype is polluted, enabling both availability and confidentiality impacts. An attacker can also override existing attributes with ones of incompatible type, which may lead to a crash (DoS: crash, exit, or restart). The consequences are context-dependent: pollution is frequently unexploitable alone and becomes critical when chained with sinks/gadgets.

*Disproof:* The claim is false if the application never reads pre-defined prototype attributes in security-sensitive paths, if all objects are created with Object.create(null), or if prototypes are frozen.

**A convincing observation for this class is: This looks like prototype pollution because the payload is textbook and the string __proto__ appears in the request, but the observable effect happens entirely client-side, in the attacker's own session.**

Derived from prototype_pollution.fp_rule.client_side_roundtrip_is_not_server_pollution, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.fp_rule.client_side_roundtrip_is_not_server_pollution) states the full boundary.

**A convincing observation for this class is: The whole list of arguments is reflected in the file /proc/self/cmdline so the first element will be at the beginning.**

Derived from prototype_pollution.auto.t.228bc545, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.auto.t.228bc545) states the full boundary.

**A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A prototype pollution report is validated only when a probe sent in one request changes an object built by a different, later request; a change reproduced only within the payload's own request does not demonstrate prototype pollution.**

Derived from prototype_pollution.fp_rule.auto.derived, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.fp_rule.auto.derived) states the full boundary.

**The evidence that identifies a prototype-pollution vulnerability is the specific merge, deep-assign or setter use on the tainted value, not the input format, because the same JSON body is inert without that sink and a different body format is equally exploitable against it.**

Mechanism: The evidence that identifies a prototype-pollution vulnerability is the specific merge, deep-assign or setter use on the tainted value, not the input format, because the same JSON body is inert without that sink and a different body format is equally exploitable against it. How to apply it in the field: treat this as the evidence it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false when the vulnerable component itself performs the merge internally on raw bytes — a framework's own body-parsing middleware, an ORM deserialising into a typed model — because there the input format is the entire attack surface and no distinct sink code exists to point at.

*Disproof:* The claim is false when the vulnerable component itself performs the merge internally on raw bytes — a framework's own body-parsing middleware, an ORM deserialising into a typed model — because there the input format is the entire attack surface and no distinct sink code exists to point at.

**A convincing observation for this class is: arguments is reflected in the file /proc/self/cmdline so the first element will be at the beginning.**

Derived from prototype_pollution.auto.t.b79a541e, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (prototype_pollution.auto.t.b79a541e) states the full boundary.

## Exploitation

**Prototype pollution sources include the URL query string and fragment (hash) via keys such as __proto__[prop] or __proto__.prop, JSON input parsed by JSON.parse (whose keys are arbitrary strings), and web messages; any of these can write to a prototype when merged recursively.**

Locating the source is the first step in any prototype-pollution test. In client-side apps, testers inject an arbitrary property via the query string, URL fragment, and any JSON input, then inspect Object.prototype in the browser console: Object.prototype.foo returning 'bar' confirms pollution. URL vectors such as ?__proto__[evilProperty]=payload rely on a URL parser handing the key to a merge routine that treats __proto__ as a prototype accessor; JSON vectors rely on JSON.parse producing an object with a literal '__proto__' key that a deep merge then resolves to the prototype. Web messages (postMessage) are also a documented source when the received message is merged into shared objects. The pollution persists because the target object shares the global prototype with all other objects in the same realm.

*Disproof:* The claim is false if the merge never uses controller-supplied keys, if keys are strictly allowlisted, if the merge targets an Object.create(null) object, or if the merge validates that '__proto__' and 'constructor' resolve to the object itself rather than the prototype.

**Prototype pollution sources include the URL query string and fragment (hash) via keys such as __proto__[prop] or __proto__.prop, JSON input parsed by JSON.parse (whose keys are arbitrary strings), and web messages; any of these can write to a prototype when merged recursively.**

Locating the source is the first step in any prototype-pollution test. In client-side apps, testers inject an arbitrary property via the query string, URL fragment, and any JSON input, then inspect Object.prototype in the browser console: Object.prototype.foo returning 'bar' confirms pollution. URL vectors such as ?__proto__[evilProperty]=payload rely on a URL parser handing the key to a merge routine that treats __proto__ as a prototype accessor; JSON vectors rely on JSON.parse producing an object with a literal '__proto__' key that a deep merge then resolves to the prototype. Web messages (postMessage) are also a documented source when the received message is merged into shared objects. The pollution persists because the target object shares the global prototype with all other objects in the same realm.

*Disproof:* The claim is false if the merge never uses controller-supplied keys, if keys are strictly allowlisted, if the merge targets an Object.create(null) object, or if the merge validates that '__proto__' and 'constructor' resolve to the object itself rather than the prototype.

**If the attacker changes the value of NODE_OPTIONS to --require /proc/self/cmdline and puts their payload in argv0 , this should work, right?**

file. Improving gadget 3 To bypass this, attackers can use two more options of the spawn() function: argv0 and shell . The first one, argv0 , controls the first element in the list of arguments passed to the new process. Usually, this is equivalent to the binary that is executed. The whole list of arguments is reflected in the file /proc/self/cmdline so the first element will be at the beginning. If the attacker changes the value of NODE_OPTIONS to --require /proc/self/cmdline and puts their payload in argv0 , this should work, right? Almost, but there is one final hurdle. Because the first argument was changed, the process can not be spawned because it is not a valid command or file path. This can be bypassed with the shell option of the spawn() function. It can be set to the path of a binary that will then be used to spawn the command within a shell. On Linux, the shell is prepended to the command and its arguments like this

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If the attacker changes the value of NODE_OPTIONS to --require /proc/self/cmdline and puts".

**Prototype Pollution occurs when attackers can gain control over properties of a prototype.**

it first looks for x in obj itself, then in obj.__proto__ , then in obj.__proto__.__proto__ , and so on. It uses the first one it finds and throws an error if it can't find x in any of obj 's prototypes. As this demonstrates, prototypes can be chained, just like classes can have multiple levels of ancestors. This MDN article explains JavaScript's inheritance in more detail if you are interested. Prototype Pollution occurs when attackers can gain control over properties of a prototype. A vulnerable code pattern where this can happen is, for instance, obj[a][b] = c : if the attacker controls the values of a , b and c , they can set " __proto__ " for a , the property name for b , and the property value for c . This will cause all objects to have a new property, which can significantly influence the target application. A common pattern in JavaScript code is to use plain objects to

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Prototype Pollution occurs when attackers can gain control over properties of a ”) does not occur under a test that isolates that control.

**console.log(obj.__proto__); // undefined If you want to harden your code base and make the exploitation of Prototype Pollution issues more difficult, there are some ways to do so, but they each come with their drawbacks.**

d. Another option is to use Object.create(null) instead of a plain object literal ( {} ) where possible. The returned object does not inherit from Object.prototype , so it is also not possible to reach that prototype, regardless of any untrusted property names being used for access: Copy to clipboard const obj = Object.create(null); 
 Object.prototype.x = 1; 
 console.log(obj.x === 1); // false 
 console.log(obj.__proto__); // undefined If you want to harden your code base and make the exploitation of Prototype Pollution issues more difficult, there are some ways to do so, but they each come with their drawbacks. The first measure is to make Object.prototype immutable by calling Object.freeze(Object.prototype) as early as possible. The disadvantages are that you would have to repeat that for every class and that some older libraries would break because they modify prototypes. The second measure only applies to Node.js, not JavaScript running in a browser. If you start the Node.js process with the --disabl

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "console.log(obj.__proto__); // undefined If you want to harden your code base and make the".

**Gadget 2: From require() to spawn() To turn this into arbitrary code execution, an attacker either needs the ability to create files on the server or another gadget to chain with the first one.**

The file is loaded using the require() function of Node.js, and the file path is not checked to be within a certain directory. The manifest is loaded from a JSON file, meaning that the resulting object inherits from Object.prototype . This makes the page routing functionality a Prototype Pollution gadget that allows executing any local JavaScript file by inserting a new mapping into the manifest. Gadget 2: From require() to spawn() To turn this into arbitrary code execution, an attacker either needs the ability to create files on the server or another gadget to chain with the first one. Since Blitz.js does not have any upload functionality by default, we need to look for existing files with interesting behavior. The file has to be present in every Blitz.js instance, so looking at Blitz.js itself and its dependencies makes the most sense. One interesting file is the Blitz.js CLI wrapper script. It will spawn the actual CLI script in a new process and exit. However, the command is

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Gadget 2: From require() to spawn() To turn this into arbitrary code execution, an attacke".

**This makes the page routing functionality a Prototype Pollution gadget that allows executing any local JavaScript file by inserting a new mapping into the manifest.**

owing is an example pages-manifest.json : Copy to clipboard { 
 "/api/rpc/signup": "pages/api/rpc/signup.js", 
 "/forgot-password": "pages/forgot-password.html" 
 } The file is loaded using the require() function of Node.js, and the file path is not checked to be within a certain directory. The manifest is loaded from a JSON file, meaning that the resulting object inherits from Object.prototype . This makes the page routing functionality a Prototype Pollution gadget that allows executing any local JavaScript file by inserting a new mapping into the manifest. Gadget 2: From require() to spawn() To turn this into arbitrary code execution, an attacker either needs the ability to create files on the server or another gadget to chain with the first one. Since Blitz.js does not have any upload functionality by default, we need to look for existing files with interesting behavior. The file has to be present in every Blitz.js instance, so looking at Blitz.js

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This makes the page routing functionality a Prototype Pollution gadget that allows executi".

**This causes the CLI wrapper script to be executed, spawning a new process with the attacker-controlled argv0 , env , and shell options.**

The attacker sends a request that abuses the Prototype Pollution issue in the RPC layer to add properties to the Object prototype. This creates a new entry pointing to the Blitz.js CLI wrapper script in the pages manifest. It also sets argv0 , env , and shell for the spawn() call in step 3. The attacker triggers the chain by sending a request to the URL of the newly created pages manifest entry. This causes the CLI wrapper script to be executed, spawning a new process with the attacker-controlled argv0 , env , and shell options. This finally executes the attacker's payload in a new process. Patch To fix the root cause of this issue, Blitz.js blocked some property names from being used in a path, namely __proto__ , constructor , and prototype . Without these properties, it is not possible to reach and poison a prototype object. This can be generalized to a JavaScript security rule of thumb: when using untrusted inputs to

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This causes the CLI wrapper script to be executed, spawning a new process with the attacke".

**A vulnerable code pattern where this can happen is, for instance, obj[a][b] = c : if the attacker controls the values of a , b and c , they can set " __proto__ " for a , the property name for b , and the property value for c .**

_ , and so on. It uses the first one it finds and throws an error if it can't find x in any of obj 's prototypes. As this demonstrates, prototypes can be chained, just like classes can have multiple levels of ancestors. This MDN article explains JavaScript's inheritance in more detail if you are interested. Prototype Pollution occurs when attackers can gain control over properties of a prototype. A vulnerable code pattern where this can happen is, for instance, obj[a][b] = c : if the attacker controls the values of a , b and c , they can set " __proto__ " for a , the property name for b , and the property value for c . This will cause all objects to have a new property, which can significantly influence the target application. A common pattern in JavaScript code is to use plain objects to pass optional arguments to a function. In the following example, the function doTask receives an object that can contain several optional arguments: Copy to clipboard function doTask(name, options) { 
 if (options.delay) { 
 /

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerable code pattern where this can happen is, for instance, obj[a][b] = c ”) does not occur under a test that isolates that control.

**A Blitz.js-based application is vulnerable if it implements at least one RPC call.**

Pollution. Then we describe the technical details of the vulnerability we discovered, its impact, and how you can prevent it in your code. Impact We discovered a Prototype Pollution vulnerability (CVE-2022-23631) in the serialization library superjson used in the RPC layer of Blitz.js. It leads to Remote Code Execution on the server, and unauthenticated attackers can exploit it over the internet. A Blitz.js-based application is vulnerable if it implements at least one RPC call. The issue has been fixed in superjson 1.8.1 and Blitz.js 0.45.3, so we recommend updating your dependencies to these versions or higher. Technical Details In this section, we will first explain how prototypes work in JavaScript and what Prototype Pollution is. Then will show a real-world example of this in Blitz.js. Finally, we will give recommendations on how to avoid Prototype Pollution vulnera

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A Blitz.js-based application is vulnerable if it implements at least one RPC call.".

**This can be bypassed with the shell option of the spawn() function.**

arguments is reflected in the file /proc/self/cmdline so the first element will be at the beginning. If the attacker changes the value of NODE_OPTIONS to --require /proc/self/cmdline and puts their payload in argv0 , this should work, right? Almost, but there is one final hurdle. Because the first argument was changed, the process can not be spawned because it is not a valid command or file path. This can be bypassed with the shell option of the spawn() function. It can be set to the path of a binary that will then be used to spawn the command within a shell. On Linux, the shell is prepended to the command and its arguments like this: /bin/myshell -c "command arg1 arg2 arg3" To set shell to the path of the node executable, the attacker can use /proc/self/exe without knowing the actual path. The final result is that a node process will be spawned as follow

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This can be bypassed with the shell option of the spawn() function.".

**Prototype pollution occurs when user-controlled input is merged into objects without sufficient sanitization, potentially enabling privilege escalation, denial of service, or remote code execution depending on the application context.**

iscovered a Prototype Pollution vulnerability in Blitz.js leading to Remote Code Execution. Learn about this bug class and how to avoid it in your code!",
"abstract": "Sonar's security research team discovered a prototype pollution vulnerability in Blitz.js, a popular full-stack React framework, which could allow attackers to manipulate JavaScript object prototypes and alter application behavior. Prototype pollution occurs when user-controlled input is merged into objects without sufficient sanitization, potentially enabling privilege escalation, denial of service, or remote code execution depending on the application context. The vulnerability was responsibly disclosed to the Blitz.js maintainers, and developers using the framework should upgrade to the patched version promptly. This finding underscores that JavaScript frameworks handling user input through object merging or deep cloning operations are particularly susceptible to prototype pollution when input validation is not rigorously enforced.",
"mainEntityOfPage

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Prototype pollution occurs when user-controlled input is merged into objects without suffi".

**"abstract": "Sonar's security research team discovered a prototype pollution vulnerability in Blitz.js, a popular full-stack React framework, which could allow attackers to manipulate JavaScript object prototypes and alter application behavior.**

nkedin.com/company/sonarsource/","https://twitter.com/sonarsource"]} {
"@context": "https://schema.org",
"@graph": [
{
"@type": "WebPage",
"name": "Remote Code Execution via Prototype Pollution in Blitz.js | Sonar",
"description": "We recently discovered a Prototype Pollution vulnerability in Blitz.js leading to Remote Code Execution. Learn about this bug class and how to avoid it in your code!",
"abstract": "Sonar's security research team discovered a prototype pollution vulnerability in Blitz.js, a popular full-stack React framework, which could allow attackers to manipulate JavaScript object prototypes and alter application behavior. Prototype pollution occurs when user-controlled input is merged into objects without sufficient sanitization, potentially enabling privilege escalation, denial of service, or remote code execution depending on the application context. The vulnerability was responsibly disclosed to the Blitz.js maintainers, and developers using the framework should upgrade to the patched version promptly. This fin

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: ""abstract": "Sonar's security research team discovered a prototype pollution vulnerability".

**Also, it is still possible to reach an object's prototype via obj.constructor.prototype , so these property names should still be blocked when validating user-controlled property names.**

use they modify prototypes. The second measure only applies to Node.js, not JavaScript running in a browser. If you start the Node.js process with the --disable-proto=delete flag , then the __proto__ property will not exist anymore, and the only way to set an object's prototype is via functions such as Reflect.setPrototypeOf() . As with the previous measure, libraries could break because of this. Also, it is still possible to reach an object's prototype via obj.constructor.prototype , so these property names should still be blocked when validating user-controlled property names. Timeline Date Action 2022-02-07 We report the issue to the Blitz.js maintainers 2022-02-07 The maintainers confirm the issue 2022-02-10 A patch is released with superjson 1.8.1 and Blitz.js 0.45.3 Summary In this publication, we covered the technical details behind a Prototype Pollution vulnerability in Blitz.js; a full-stack React framework. Attackers can use the vulnerability to execute code on

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Also, it is still possible to reach an object's prototype via obj.constructor.prototype , ".

**Finally, we will give recommendations on how to avoid Prototype Pollution vulnerabilities in your JavaScript code.**

Blitz.js-based application is vulnerable if it implements at least one RPC call. The issue has been fixed in superjson 1.8.1 and Blitz.js 0.45.3, so we recommend updating your dependencies to these versions or higher. Technical Details In this section, we will first explain how prototypes work in JavaScript and what Prototype Pollution is. Then will show a real-world example of this in Blitz.js. Finally, we will give recommendations on how to avoid Prototype Pollution vulnerabilities in your JavaScript code. What is Prototype Pollution? In JavaScript, classes are implemented using so-called prototypes . Any object's prototype is accessible via the __proto__ property, e.g. the following is true: "abc".__proto__ === String.prototype . An object inherits all properties from its prototype, which is why "abc".substring(1) works: the string inherits the substring function from its prototype, String.prototy

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Finally, we will give recommendations on how to avoid Prototype Pollution vulnerabilities ".

**This finding highlights how JavaScript frameworks that handle user input through object merging or deep cloning operations are particularly susceptible to prototype pollution if input is not rigorously validated.**

plication behavior. Prototype pollution vulnerabilities arise when user-controlled input is merged into objects without sufficient sanitization, potentially enabling privilege escalation, denial of service, or remote code execution depending on the application. The vulnerability was responsibly disclosed to the Blitz.js maintainers; developers using Blitz.js should upgrade to the patched version. This finding highlights how JavaScript frameworks that handle user input through object merging or deep cloning operations are particularly susceptible to prototype pollution if input is not rigorously validated. Third-party dependencies are an easy way for developers to add functionality to their applications. This is great for productivity, but it also adds more attack surface and potential for bugs. While relying on battle-proven libraries is better than re-inventing the wheel, it is also important to check this hidden part of your code base for security vulnerabilities. As part of our commitment to he

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This finding highlights how JavaScript frameworks that handle user input through object me".

**However, the command is fixed, and the arguments are not controllable, so how can attackers use this?**

ain with the first one. Since Blitz.js does not have any upload functionality by default, we need to look for existing files with interesting behavior. The file has to be present in every Blitz.js instance, so looking at Blitz.js itself and its dependencies makes the most sense. One interesting file is the Blitz.js CLI wrapper script. It will spawn the actual CLI script in a new process and exit. However, the command is fixed, and the arguments are not controllable, so how can attackers use this? Gadget 3: From spawn() to arbitrary code execution Spawning a new process is a known Prototype Pollution gadget that was made popular by Michał Bentkowski when he used it to exploit Kibana . Indeed, the spawn() function receives optional arguments via an object: This can be used to set the environment variables for the child process with the env property. This can be used to set NODE_OPTIONS to s

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, the command is fixed, and the arguments are not controllable, so how can attacker".

**When an app strips the literal key __proto__ from request bodies, the same pollution succeeds via {"constructor":{"prototype":{"<key>":"<value>"}}} because the prototype is still reachable as obj.constructor.prototype.**

Step 1: send {"__proto__":{"pp1":"x"}} and check for cross-request inheritance to establish a baseline. Step 2: send {"constructor":{"prototype":{"pp2":"x"}}} to the same endpoint. Step 3: on a fresh request, read pp2 and pp1 on a new object. Sonar's hardening notes state the bypass explicitly: disabling __proto__ with --disable-proto=delete does not close the hole, because it is still possible to reach an object's prototype via obj.constructor.prototype, so those property names should still be blocked when validating user-controlled property names. Testing both spellings is therefore the minimum; a filter that only greps for the seven characters of __proto__ is a bypassable filter, and the constructor spelling is the observation that separates "filtered" from "actually safe".

*Disproof:* If the constructor spelling is stripped, coerced to a string, or the merge sink copies own properties only into a null-prototype target, then neither payload reaches a prototype and no inherited key appears on a fresh object: the bypass claim is false for that sink.

**UOPF uses `undefined` properties as concolic symbols to automatically detect and chain PP gadgets in Node.js template engines to RCE (IEEE S&P 2024), outperforming Silent Spring — the gadget is in the *template engine's* handling of undefined, not a generic merge sink.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: PP-2 Undefined-oriented Programming — template-engine gadget chaining (2024)

*Disproof:* ** The template engine handles undefined keys safely / the chained gadget does not reach a sink; a fresh object after the payload shows no inherited property.

## Variations

**If an application strips the literal '__proto__' key from input, the '__proto__' accessor can be avoided entirely by using 'constructor.prototype': for any object created by a constructor, myObject.constructor.prototype resolves to the same prototype as myObject.__proto__, so keys 'constructor' and 'prototype' provide an alternative route to pollute Object.prototype (or String.prototype/Array.prototype).**

Every JavaScript object has a constructor property referencing the constructor function that created it, unless its prototype is set to null. Because functions are objects too, each constructor has a prototype property pointing to the prototype assigned to objects created by that constructor; therefore myObject.constructor.prototype is equivalent to myObject.__proto__. If the merge sanitizes only the '__proto__' string, input such as {'constructor': {'prototype': {'isAdmin': true}}} still reaches Object.prototype (for plain objects, constructor === Object). The same technique applies to String.prototype and Array.prototype via their constructors. This is the canonical bypass for __proto__-denylist defenses and is why mitigations must block any key that resolves to the prototype, not just the '__proto__' string.

*Disproof:* The claim is false if the merge validates that the constructor key equals the object's own constructor, if the target has no constructor (Object.create(null)), or if prototypes are frozen after initialization.

**A sanitizer that removes only the first occurrence of the literal '__proto__' substring is bypassable: a key such as '__pro__proto__to__' survives a single strip and resolves to '__proto__' when the merge follows the dotted name, polluting the prototype.**

Defenses often implement a simple denylist: replace('__proto__','') once on the input key. Consider the URL vulnerable-website.com/?__pro__proto__to__.gadget=payload. After one strip the key becomes '__proto__.gadget=payload', which is a potentially valid prototype-pollution source: the URL parser yields the key '__proto__' (via the dotted name) and the merge assigns onto the prototype. The correct defense is a recursive sanitize loop (replace repeatedly until the token is gone) or a schema-based allowlist, plus Object.create(null) targets.

*Disproof:* The claim is false if the sanitizer loops until all '__proto__' substrings are removed, or if the merge library ignores keys that contain '__proto__' as a substring.

**If an application strips the literal '__proto__' key from input, the '__proto__' accessor can be avoided entirely by using 'constructor.prototype': for any object created by a constructor, myObject.constructor.prototype resolves to the same prototype as myObject.__proto__, so keys 'constructor' and 'prototype' provide an alternative route to pollute Object.prototype (or String.prototype/Array.prototype).**

Every JavaScript object has a constructor property referencing the constructor function that created it, unless its prototype is set to null. Because functions are objects too, each constructor has a prototype property pointing to the prototype assigned to objects created by that constructor; therefore myObject.constructor.prototype is equivalent to myObject.__proto__. If the merge sanitizes only the '__proto__' string, input such as {'constructor': {'prototype': {'isAdmin': true}}} still reaches Object.prototype (for plain objects, constructor === Object). The same technique applies to String.prototype and Array.prototype via their constructors. This is the canonical bypass for __proto__-denylist defenses and is why mitigations must block any key that resolves to the prototype, not just the '__proto__' string.

*Disproof:* The claim is false if the merge validates that the constructor key equals the object's own constructor, if the target has no constructor (Object.create(null)), or if prototypes are frozen after initialization.

**A sanitizer that removes only the first occurrence of the literal '__proto__' substring is bypassable: a key such as '__pro__proto__to__' survives a single strip and resolves to '__proto__' when the merge follows the dotted name, polluting the prototype.**

Defenses often implement a simple denylist: replace('__proto__','') once on the input key. Consider the URL vulnerable-website.com/?__pro__proto__to__.gadget=payload. After one strip the key becomes '__proto__.gadget=payload', which is a potentially valid prototype-pollution source: the URL parser yields the key '__proto__' (via the dotted name) and the merge assigns onto the prototype. The correct defense is a recursive sanitize loop (replace repeatedly until the token is gone) or a schema-based allowlist, plus Object.create(null) targets.

*Disproof:* The claim is false if the sanitizer loops until all '__proto__' substrings are removed, or if the merge library ignores keys that contain '__proto__' as a substring.

**A validation control that only checks the top-level keys of a request body is bypassed by prototype pollution, because a recursive merge descends into nested objects and the dangerous key can sit several levels down where the allowlist never looked.**

Mechanism: A validation control that only checks the top-level keys of a request body is bypassed by prototype pollution, because a recursive merge descends into nested objects and the dangerous key can sit several levels down where the allowlist never looked. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is false when the check is applied recursively at every depth and the merge refuses to recurse into any key that is not a plain string-keyed object, or when the merge never treats `__proto__`/`constructor`/`prototype` as writable slots; then the nested payload cannot reach the prototype and the shallow-check bypass does not exist.

*Disproof:* The rule is false when the check is applied recursively at every depth and the merge refuses to recurse into any key that is not a plain string-keyed object, or when the merge never treats `__proto__`/`constructor`/`prototype` as writable slots; then the nested payload cannot reach the prototype and the shallow-check bypass does not exist.

**A prototype pollution variant exploits a special attribute such as __proto__ to access the prototype, because the special attribute gives access to the object prototype.**

Test procedure: record the attribute value for a normal object as the baseline, then submit the special attribute in a merge and compare the resulting attributes against the baseline and against a normal attribute as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Attributes injected via the special attribute that appear on other objects show the exploitation variant.

*Disproof:* Refuted when the special attribute creates no attributes on other objects and matches the normal-attribute control, so the prototype was not accessed. The distinguishing check is the other-object attributes versus the baseline.

**Constructor prototype pollution is a variant where a constructor.prototype path in the payload pollutes the prototype through a nested object merge.**

Mechanism: constructor prototype pollution uses a constructor and prototype path in the payload, so a deep merge writes to Object.prototype through the constructor. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when a constructor.prototype payload does not pollute new objects and the merge ignores prototype paths.

**A prototype pollution variant uses constructor and prototype keys rather than __proto__, so blocking only the __proto__ key still allows the merge to assign nested properties onto the prototype.**

The sub-form is the constructor.prototype route: the weakness is exploited through special attributes called proto, constructor or prototype, so a filter that blocks only __proto__ misses the constructor path. The probe sends the same payload with a constructor.prototype key instead of __proto__ and compares a fresh object's inherited properties with the __proto__ baseline, verifying the variant when the constructor form pollutes and the blocked form does not. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the constructor.prototype payload leaves a fresh object clean and matching the baseline, showing the merge blocks prototype attributes generally.

**A prototype pollution variant arrives through JSON input that is recursively merged into an existing object, so a __proto__ key in the JSON payload pollutes the object's prototype rather than the object itself.**

The sub-form is JSON-merge pollution: user-controllable objects are often derived from a JSON string with JSON.parse, which treats __proto__ as an arbitrary string key, and a recursive merge then assigns nested properties to the object's prototype. The probe sends a JSON payload with a __proto__ key and compares a fresh object's properties with a benign payload baseline, verifying the variant when the fresh object inherits the injected property. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so a fresh object after the payload shows no injected property and matches the benign baseline, showing the merge did not assign to the prototype.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.prototype_pollution.auto.01` — prototype_pollution: observe, exercise, confirm (goal: `Establish, exercise and confirm a prototype_pollution condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a prototype_pollution finding until it is distinguished from the adjacent behaviour this class also covers. "Prototype pollution requires an untrusted JSON body or query object to reach a sink that merges, extends, clones or deep-assigns it into a server-side object; where user input is only read as a scalar and never merged, no payload can..." and "A prototype pollution report is validated only when a probe sent in one request changes an object built by a different, later request; a change reproduced only within the payload's own request does not demonstrate prototype pollution." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Prototype pollution requires an untrusted JSON body or query object to reach a sink that merges, extends, clones or deep-assigns it into a server-side object; where user input is only read as a scalar and never merged, no payload can...

Adjacent behaviour that produces the same observable result: A prototype pollution report is validated only when a probe sent in one request changes an object built by a different, later request; a change reproduced only within the payload's own request does not demonstrate prototype pollution.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A prototype pollution report is validated only when a probe sent in on" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**A JSON body containing __proto__ that round-trips through the attacker's own browser or a client-side merge, with no server-side state change, is NOT server-side prototype pollution and must not be filed as this class.**

This looks like prototype pollution because the payload is textbook and the string __proto__ appears in the request, but the observable effect happens entirely client-side, in the attacker's own session. The separating observation is WHO holds the polluted prototype and WHEN: client-side, the injected key is visible only in that browser's DOM/JS context and vanishes on reload; server-side, the key appears in a later request handled by the server and survives a new session. Concretely: fire {"__proto__":{"polluted":"yes"}} at an endpoint, then read the value with a clean second request from a different client with no cookies. If the value appears only in the first browser's document, the finding is a client-side DOM/merge artefact (real, but a different class and much lower impact). The same separation applies to a static-analysis hit on a merge call with no attacker-controlled path: a tool that floods pull requests with low-confidence findings trains developers to ignore it, so the sink alone is never a finding without a reachable path.

*Disproof:* Send the identical payload from a fresh HTTP client that never loaded the app's JavaScript, then request an unrelated endpoint; if the inherited key appears in that server response the pollution is server-side after all and this fp_rule does not apply to it.

**An application that explicitly defines `__proto__` as an own property on one object via Object.defineProperty has not polluted anything: the accessor is shadowed for that object only, and the prototype chain of every other object is unchanged.**

Mechanism: An application that explicitly defines `__proto__` as an own property on one object via Object.defineProperty has not polluted anything: the accessor is shadowed for that object only, and the prototype chain of every other object is unchanged. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false when the same call is made on `Object.prototype` itself rather than on an instance, or when the application assigns through the accessor on a shared prototype object; those two cases mutate the chain globally and are genuine pollution despite the identical call syntax.

*Disproof:* The claim is false when the same call is made on `Object.prototype` itself rather than on an instance, or when the application assigns through the accessor on a shared prototype object; those two cases mutate the chain globally and are genuine pollution despite the identical call syntax.

**A payload delivered as a JSON request body and parsed with JSON.parse does not pollute the prototype on its own: the parsed object gets `__proto__` as an ordinary own property, so the absence of inherited state on a fresh object is proof the parser was not the vulnerable step.**

Mechanism: A payload delivered as a JSON request body and parsed with JSON.parse does not pollute the prototype on its own: the parsed object gets `__proto__` as an ordinary own property, so the absence of inherited state on a fresh object is proof the parser was not the vulnerable step. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The rule is wrong when the parsed object is afterwards merged or assigned into another object by a recursive merge or setter-based copy that walks own keys, because at that point the own `__proto__` key is written through the setter and does mutate the prototype; the parser is innocent but the copy is the sink.

*Disproof:* The rule is wrong when the parsed object is afterwards merged or assigned into another object by a recursive merge or setter-based copy that walks own keys, because at that point the own `__proto__` key is written through the setter and does mutate the prototype; the parser is innocent but the copy is the sink.
**Hypothesis:** An application that explicitly defines `__proto__` as an own property on one object via Object.defineProperty has not polluted anything: the accessor is shadowed for that object only, and the prototype chain of every other object is unchanged.
- Invalidated by: The claim is false when the same call is made on `Object.prototype` itself rather than on an instance, or when the application assigns through the accessor on a shared prototype object; those two cases mutate the chain globally and are genuine pollution despite the identical call syntax.
- **Rejection rule:** An application that explicitly defines `__proto__` as an own property on one object via Object.defineProperty has not polluted anything: the accessor is shadowed for that object only, and the prototype chain of every other object is unchanged.

**Hypothesis:** A JSON body containing __proto__ proves prototype pollution
- Invalidated by: the injected property appeared only in the attacker response and a fresh request object was clean, so no shared prototype was polluted
- **Rejection rule:** a __proto__ key in a request body is not pollution until the property appears on objects that never received the payload; test a fresh object

**Hypothesis:** An object that gains a property after a crafted request proves pollution
- Invalidated by: the clean request defaults were unchanged and the property was absent, so the crafted request affected only its own response object
- **Rejection rule:** a property in one response is request-scoped data, not prototype pollution; require it to persist into a clean request object before reporting

**Hypothesis:** A constructor.prototype payload in a query string proves the server is polluted
- Invalidated by: the second response contained no injected property and matched the benign control exactly, so the query value was not merged into a shared object
- **Rejection rule:** a dangerous key in a query string is not pollution until a clean request inherits the property; test the inheritance, not the key presence

**Hypothesis:** A JSON parser that accepts __proto__ proves the application merges unsafely
- Invalidated by: the echo endpoint reflected the key but the merge endpoint defaults stayed clean, so acceptance by a parser did not imply unsafe merging
- **Rejection rule:** parser acceptance is not unsafe merging; require a defaults object to actually inherit the injected property before claiming pollution

## Validation

**Prototype pollution is proved by a property that is visible on an object the test never sent any payload to — a freshly constructed `({})` in the same process returning the injected key — because a successful assignment to the prototype is by definition visible through the whole prototype chain.**

Mechanism: Prototype pollution is proved by a property that is visible on an object the test never sent any payload to — a freshly constructed `({})` in the same process returning the injected key — because a successful assignment to the prototype is by definition visible through the whole prototype chain. How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The claim is false when the visible property is actually an own property of that object (a framework merged the request body into a shared singleton config, a middleware cached the parsed body on the object, or a test harness reused the same object reference), in which case the value is local, not inherited, and must be distinguished by checking the own-property descriptor rather than the value alone.

*Disproof:* The claim is false when the visible property is actually an own property of that object (a framework merged the request body into a shared singleton config, a middleware cached the parsed body on the object, or a test harness reused the same object reference), in which case the value is local, not inherited, and must be distinguished by checking the own-property descriptor rather than the value alone.

**A prototype pollution report is validated only when a probe sent in one request changes an object built by a different, later request; a change reproduced only within the payload's own request does not demonstrate prototype pollution.**

The validation is a differential test with a clean baseline. Record the response of an unrelated read endpoint before any payload; send the pollution payload; re-run the identical read with no payload and no session change; the finding holds only if the second read differs in a way attributable to an inherited property. This mirrors the property that makes a dynamic finding credible in the first place - a finding is reproduced against a real endpoint rather than inferred from a code path - and it is what separates a hand-verified report from the alerts a static tool emits, whose false-positive rate varies by language, rule set, framework support and tuning. Save both raw responses in the report. If you cannot reproduce the cross-request delta on a second run, the finding is a per-request artefact and belongs in the false-positive queue, not the corpus.

*Disproof:* Re-run the read-only baseline three times with no payload in between and confirm the response is byte-identical every time; if the suspected inherited property disappears on the second read, or never appears without the payload in the same request, there is no cross-request state change and the pollution claim is not validated.

**A product that does not control modifications of object prototype attributes lets an attacker pollute the prototype, because upstream input can initialize or update prototype properties.**

Test procedure: record an object property for a clean input as the baseline, then supply input naming a prototype attribute and compare the property on a new object against the baseline and against a benign attribute as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A polluted prototype property that appears on a new object shows prototype pollution.

*Disproof:* Refuted when an input naming a prototype attribute does not change properties on a new object and the result matches the baseline, so pollution did not occur. The distinguishing check is the new-object property with the prototype input versus the baseline.

**A prototype pollution test is proven when a merge operation assigns nested properties to the prototype instead of the target object, because the polluted property appears on every object.**

Test procedure: record the property value on a fresh object as the baseline, then submit a polluting merge payload and compare the fresh-object property against the baseline and against a non-polluting merge as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A polluted property present on a fresh object proves the merge assigned to the prototype.

*Disproof:* Refuted when a fresh object shows no polluted property and matches the baseline, so the merge did not pollute the prototype. The distinguishing check is the fresh-object property versus the baseline.

**To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from prototype_pollution.fp_rule.json_parse_creates_an_own_proto_key_not_a_polluted_prototype, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (prototype_pollution.fp_rule.json_parse_creates_an_own_proto_key_not_a_polluted_prototype) states the full boundary.

**To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from prototype_pollution.bypass.a_recursive_merge_that_walks_own_keys_defeats_a_shallow_key_allowlist, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (prototype_pollution.bypass.a_recursive_merge_that_walks_own_keys_defeats_a_shallow_key_allowlist) states the full boundary.

**To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from prototype_pollution.fp_rule.defining_an_own_proto_property_is_not_pollution, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (prototype_pollution.fp_rule.defining_an_own_proto_property_is_not_pollution) states the full boundary.

**Prototype pollution is proved by supplying a __proto__ or constructor property in a JSON payload and observing the polluted property on a new object.**

Mechanism: prototype pollution merges user-controlled JSON into an object, so a __proto__ property in the payload pollutes Object.prototype for new objects. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the polluted property does not appear on a new object and Object.prototype remains unchanged after the payload.

**To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.**

Derived from prototype_pollution.validation.proof_is_inherited_property_visibility_on_an_object_you_never_touched, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (prototype_pollution.validation.proof_is_inherited_property_visibility_on_an_object_you_never_touched) states the full boundary.

**To decide this case, observe: Hypothesis under test: Prototype pollution requires an untrusted JSON body or query object to reach a sink that merges, extends, clones or deep-assigns it into a server-side object; where user input is only read as a scalar and never merged, no payload can...**

Derived from prototype_pollution.fp_rule.auto.derived, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (prototype_pollution.fp_rule.auto.derived) states the full boundary.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **blog.orange.tw** (writeup)
  - <https://blog.orange.tw/posts/2023-08-2023-webconf-the-evolution-of-web-security/>
- **blog.sonarsource.com** (research)
  - <https://blog.sonarsource.com/blitzjs-prototype-pollution/>
  - <https://blog.sonarsource.com/etherpad-code-execution-vulnerabilities/>
  - <https://blog.sonarsource.com/scripting-outside-the-box-api-client-security-risks-part-1/>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html>
- **cwe.mitre.org** (taxonomy)
  - <https://cwe.mitre.org/data/definitions/1321.html>
- **developer.mozilla.org** (writeup)
  - <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/parse>
  - <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/create>
  - <https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto>
  - <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution>
- **link.springer.com** (research)
  - <https://link.springer.com/chapter/10.1007/978-3-032-21174-3_26>
- **portswigger.net** (docs)
  - <https://portswigger.net/web-security/prototype-pollution>
  - <https://portswigger.net/web-security/prototype-pollution/client-side>
  - <https://portswigger.net/web-security/prototype-pollution/server-side>
- **semgrep.dev** (writeup)
  - <https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/>
- **usenix.org** (primary)
  - <https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov>
- **www.semanticscholar.org** (research)
  - <https://www.semanticscholar.org/paper/Follow-My-Flow:-Unveiling-Client-Side-Prototype-One-Kang-Lyu/6809e9c549c9b361e4d4ea7facb9a76342a3cb1e>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
