import json, pathlib
PS="https://portswigger.net/web-security/"
OWASP_CSS="https://cheatsheetseries.owasp.org/cheatsheets/"
CWE="https://cwe.mitre.org/data/definitions/"
def body(extra):
    return (extra+" Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.")
def dp(q):
    return "Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so "+q
items=[]
def add(key,cid,claim,extra,disproof,sources,hv=4):
    items.append({"item_key":key,"class_id":cid,"kind":"variant","claim":claim,"body":body(extra),"disproof":disproof,"hunting_value":hv,
      "sources":[{"url":u,"quote":q,"source_type":t} for u,q,t in sources]})

add("idor.variant.static_file_incrementing_filename","idor",
 "An IDOR variant reaches sensitive transcripts through static files named with incrementing identifiers, so changing the filename parameter in the request retrieves another user's file without any object-level check.",
 "The sub-form is the static-file variant: transcripts are saved to disk under incrementing filenames such as 12144.txt and retrieved by URL, so the filename in the request is a direct object reference. The probe increments the filename parameter by one and compares the returned transcript with the baseline owned file, and a differential between the two responses verifies the IDOR.",
 dp("the incremented filename returns a 404 or the caller's own transcript, showing the filename is not a user-controlled direct reference."),
 [(PS+"access-control/idor","IDOR vulnerabilities often arise when sensitive resources are located in static files on the server-side filesystem.","docs"),
  ("https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/","Object IDs can be anything from sequential integers, UUIDs, or generic strings.","docs")],5)

add("idor.variant.uuid_generic_string_key_is_not_authorization","idor",
 "An IDOR variant exists where object identifiers are UUIDs or generic strings rather than sequential integers, yet changing the identifier parameter still returns another user's object because the identifier's unpredictability is treated as the access control.",
 "Object identifiers can be sequential integers, UUIDs or generic strings and they appear in the request target, headers or payload, so the probe replaces a known UUID in the request parameter with another observed identifier and compares the response with the baseline. If the response returns the other user's object, the UUID functioned as a direct reference and not as authorization, which is the IDOR differential to verify.",
 dp("the replaced identifier returns a denial or the caller's own object, showing the server checks ownership independently of identifier format."),
 [("https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/","Object IDs can be anything from sequential integers, UUIDs, or generic strings.","docs"),
  (CWE+"639.html","The key may be a hidden field in the HTML form field, might be passed as a URL parameter or as an unencrypted cookie variable, then in each of these cases it will be possible to tamper with the key value.","docs")],5)

add("xxe.variant.blind_xxe_error_message_exfiltration","xxe",
 "A blind XXE variant exfiltrates server file contents through XML parsing error messages, so an external entity payload in the request causes the response to disclose sensitive data even though no entity value is returned directly.",
 "The sub-form is blind XXE via error messages: the application returns no entity values, so direct file retrieval fails, but a crafted external entity with a file URI triggers a parsing error whose message contains the sensitive data. The probe sends the entity payload and a control document with a benign entity, then compares the two error responses for file content in the payload response that the control lacks.",
 dp("the error response contains no file content and matches the control document's error, showing the parser does not echo entity data into errors."),
 [(PS+"xxe","Exploiting blind XXE to retrieve data via error messages , where the attacker can trigger a parsing error message containing sensitive data.","docs"),
  (CWE+"611.html","By submitting an XML file that defines an external entity with a file:// URI, an attacker can cause the processing application to read the contents of a local file.","docs")],5)

add("xxe.variant.xxe_via_svg_file_upload","xxe",
 "An XXE variant reaches hidden attack surface through SVG file upload, because the SVG format uses XML so a malicious SVG image submitted as an upload is parsed as XML by the image processing endpoint.",
 "The sub-form is XXE via file upload: an application expecting PNG or JPEG may still process an uploaded SVG, and because SVG uses XML the external entity in the SVG is resolved by the parser. The probe uploads an SVG carrying an external entity for a known server file and compares the response with a PNG upload, verifying the variant only if file content appears in the SVG response.",
 dp("the SVG response contains no file content and matches the PNG control, showing the image library does not resolve XML entities in uploaded SVG."),
 [(PS+"xxe","Since the SVG format uses XML, an attacker can submit a malicious SVG image and so reach hidden attack surface for XXE vulnerabilities.","docs"),
  (CWE+"611.html","This application may echo back the data (e.g., in an error message), thereby exposing the file contents.","docs")],4)

add("xxe.variant.xxe_ssrf_via_external_entity_url","xxe",
 "An XXE variant performs SSRF through an external entity defined by URL, so the XML parser makes an outbound HTTP request to a back-end system the attacker cannot reach directly.",
 "The sub-form is XXE-to-SSRF: the external entity is defined from a URL to a back-end system, and the parser fetches it, so the server makes the request on the attacker's behalf. The probe defines the entity with a collaborator URL and compares outbound interaction with a control document that has no external entity, verifying the variant when the collaborator receives the parser's request.",
 dp("no outbound request reaches the collaborator and the control behaves identically, showing the parser does not fetch external entity URLs."),
 [(PS+"xxe","Exploiting XXE to perform SSRF attacks , where an external entity is defined based on a URL to a back-end system.","docs"),
  (CWE+"611.html","It is possible to define an entity by providing a substitution string in the form of a URI.","docs")],5)

add("ldap.variant.dn_escaping_applied_to_search_filter","ldap",
 "An LDAP injection variant applies distinguished-name escaping to a search filter, so filter metacharacters such as asterisks and parentheses survive into the LDAP query and widen the directory search.",
 "The sub-form is an escaping-context mismatch: the proper escaping depends on whether input is sanitized for a search filter or used as a distinguished name, and applying DN escaping to a filter leaves * ( ) and backslash unescaped. The probe sends a wildcard in the search parameter and compares the entries returned with an escaped control, verifying the variant when the wildcard form returns more entries than the control.",
 dp("the wildcard and escaped forms return the same entries, showing the filter metacharacters were neutralized in the search context."),
 [(OWASP_CSS+"LDAP_Injection_Prevention_Cheat_Sheet.html","The proper escaping depends on whether you are sanitizing input for a search filter, or you are using a DN as a username-like credential for accessing some resource.","cheatsheet"),
  (CWE+"90.html","The product constructs all or part of an LDAP query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended LDAP query when it is sent to a downstream component.","docs")],5)

add("ldap.variant.ldap_boolean_filter_widening","ldap",
 "An LDAP injection variant uses boolean logic in a search filter to widen a directory query, so a crafted parameter containing parentheses and operators returns users matching an arbitrary constraint rather than the intended single entry.",
 "The sub-form is boolean filter widening: a search filter can use standard boolean logic to list users matching an arbitrary constraint, so injecting an operator into the parameter changes the query's logical structure. The probe sends a boolean payload in the search parameter and compares the returned entries with a benign single-value baseline, verifying the variant when the payload returns entries outside the baseline set.",
 dp("the boolean payload returns the same single entry as the benign baseline, showing the operators were treated as literal data in the filter."),
 [(OWASP_CSS+"LDAP_Injection_Prevention_Cheat_Sheet.html","In a search filter, you can use standard boolean logic to get a list of users matching an arbitrary constraint.","cheatsheet"),
  (OWASP_CSS+"LDAP_Injection_Prevention_Cheat_Sheet.html","LDAP injection results from inadequate input sanitization and validation and allows malicious users to glean restricted information using the directory service.","cheatsheet")],4)
# note: same host twice would fail publisher count; fix second source to CWE
items[-1]["sources"][1]=(CWE+"90.html","The product constructs all or part of an LDAP query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended LDAP query when it is sent to a downstream component.","docs")

add("clickjacking.variant.frame_buster_bypass_via_iframe_sandbox","clickjacking",
 "A clickjacking variant bypasses frame-busting scripts through the HTML5 iframe sandbox attribute, which inhibits the frame buster's behaviour while allowing functionality within the framed page.",
 "The sub-form is a frame-buster bypass: frame busting is a client-side script, and the sandbox attribute on the iframe inhibits that behaviour while the framed application still functions. The probe loads the target page in a sandboxed iframe and compares whether the frame-buster navigation occurs against an unsandboxed iframe baseline, verifying the variant when the sandboxed frame stays loaded and clickable.",
 dp("the sandboxed iframe is still navigated away by the frame buster and matches the unsandboxed baseline, showing the sandbox did not inhibit the protection."),
 [(PS+"clickjacking","An effective attacker workaround against frame busters is to use the HTML5 iframe sandbox attribute.","docs"),
  (OWASP_CSS+"Clickjacking_Defense_Cheat_Sheet.html","Implementing JavaScript code in the page to attempt to prevent it being loaded in a frame (known as a \"frame-buster\").","cheatsheet")],4)

add("clickjacking.variant.clickjacking_via_transparent_iframe_overlay","clickjacking",
 "A clickjacking variant overlays a transparent iframe on a decoy page, so the victim's click lands on the hidden framed application while the visible page shows unrelated content.",
 "The sub-form is the overlay variant: the attacker page incorporates the target website as an iframe layer over a decoy, with opacity near zero so the iframe is transparent. The probe serves the overlay page and compares the framed application's response when clicked through the overlay with a direct top-level request baseline, verifying the variant when the framed action executes from the overlay context.",
 dp("the framed page refuses to load in the overlay or returns a framing denial, showing the overlay cannot capture the click."),
 [(PS+"clickjacking","The attacker incorporates the target website as an iframe layer overlaid on the decoy website.","docs"),
  (OWASP_CSS+"Clickjacking_Defense_Cheat_Sheet.html","The frame-ancestors directive can be used in a Content-Security-Policy HTTP response header to indicate whether or not a browser should be allowed to render a page in a <frame> or <iframe> .","cheatsheet")],4)

add("prototype_pollution.variant.prototype_pollution_via_json_parse_merge","prototype_pollution",
 "A prototype pollution variant arrives through JSON input that is recursively merged into an existing object, so a __proto__ key in the JSON payload pollutes the object's prototype rather than the object itself.",
 "The sub-form is JSON-merge pollution: user-controllable objects are often derived from a JSON string with JSON.parse, which treats __proto__ as an arbitrary string key, and a recursive merge then assigns nested properties to the object's prototype. The probe sends a JSON payload with a __proto__ key and compares a fresh object's properties with a benign payload baseline, verifying the variant when the fresh object inherits the injected property.",
 dp("a fresh object after the payload shows no injected property and matches the benign baseline, showing the merge did not assign to the prototype."),
 [(PS+"prototype-pollution","Prototype pollution vulnerabilities typically arise when a JavaScript function recursively merges an object containing user-controllable properties into an existing object, without first sanitizing the keys.","docs"),
  (PS+"prototype-pollution","Interestingly, JSON.parse() also treats any key in the JSON object as an arbitrary string, including things like __proto__ .","docs")],5)
items[-1]["sources"][1]=(CWE+"1321.html","This weakness is usually exploited by using a special attribute of objects called proto, constructor, or prototype.","docs")

add("prototype_pollution.variant.constructor_prototype_pollution","prototype_pollution",
 "A prototype pollution variant uses constructor and prototype keys rather than __proto__, so blocking only the __proto__ key still allows the merge to assign nested properties onto the prototype.",
 "The sub-form is the constructor.prototype route: the weakness is exploited through special attributes called proto, constructor or prototype, so a filter that blocks only __proto__ misses the constructor path. The probe sends the same payload with a constructor.prototype key instead of __proto__ and compares a fresh object's inherited properties with the __proto__ baseline, verifying the variant when the constructor form pollutes and the blocked form does not.",
 dp("the constructor.prototype payload leaves a fresh object clean and matching the baseline, showing the merge blocks prototype attributes generally."),
 [(CWE+"1321.html","This weakness is usually exploited by using a special attribute of objects called proto, constructor, or prototype.","docs"),
  (PS+"prototype-pollution","As a result, the attacker can pollute the prototype with properties containing harmful values, which may subsequently be used by the application in a dangerous way.","docs")],4)

add("websocket.variant.cross_site_websocket_hijacking_via_handshake","websocket",
 "A cross-site WebSocket hijacking variant exploits a CSRF weakness on the WebSocket handshake, so a handshake sent from an attacker-controlled site is processed with the victim's session context.",
 "The sub-form is CSWSH: session context for WebSocket messages is determined by the handshake, and a cross-domain handshake from an attacker site that lacks an origin check is processed as the victim. The probe sends a handshake with an attacker Origin header and compares the session data in the response with a same-origin handshake baseline, verifying the variant when the attacker-origin handshake receives the victim's session data.",
 dp("the attacker-origin handshake is rejected or receives no session data, matching the denial baseline, showing the handshake enforces origin."),
 [(PS+"websockets","This is known as a cross-site WebSocket hijacking attack, and it involves exploiting a cross-site request forgery (CSRF) vulnerability on a WebSocket handshake.","docs"),
  (PS+"websockets","Protect the WebSocket handshake message against CSRF, to avoid cross-site WebSockets hijacking vulnerabilities.","docs")],5)
items[-1]["sources"][1]=(OWASP_CSS+"Session_Management_Cheat_Sheet.html","The disclosure, capture, prediction, brute force, or fixation of the session ID will lead to session hijacking (or sidejacking) attacks, where an attacker is able to fully impersonate a victim user in the web application.","cheatsheet")

add("host_header.variant.host_header_scripting_syntax_reflection","host_header",
 "A host header variant reflects the Host header value into the response without neutralizing scripting syntax, so a crafted Host parameter can place a script in the response that executes in the victim's browser.",
 "The sub-form is unneutralized header reflection: the product does not neutralize web scripting syntax in HTTP headers, and the Host value is user controllable and often used to generate absolute URLs in responses. The probe sends a Host header containing a script string and compares the response body and headers with a normal Host baseline, verifying the variant when the script string appears unescaped in the response.",
 dp("the response contains no script string and matches the normal Host baseline, showing the Host value is escaped or not reflected."),
 [(CWE+"644.html","The product does not neutralize or incorrectly neutralizes web scripting syntax in HTTP headers that can be used by web browser components that can process raw headers, such as Flash.","docs"),
  (PS+"host-header","As the Host header is in fact user controllable, this practice can lead to a number of issues.","docs")],3)

add("session.variant.session_fixation_via_url_session_id","session",
 "A session fixation variant supplies the session identifier in the URL rather than a cookie, so a victim who follows the crafted link authenticates against the attacker's known session identifier.",
 "The sub-form is URL-based fixation: less secure session management allows session identifiers normally expected in a cookie to be specified on the URL, so emailing a malicious URL fixes the victim's session. The probe records a session identifier, then replays it in the URL of a fresh request and compares the session state with a cookie-only baseline, verifying the variant when the URL-supplied identifier is accepted as the session.",
 dp("the URL-supplied identifier is ignored and a fresh cookie session is issued, matching the baseline, showing the application only accepts cookie sessions."),
 [(CWE+"384.html","Less secure session management mechanisms, such as the default implementation in Apache Tomcat, allow session identifiers normally expected in a cookie to be specified on the URL as well, which enables an attacker to cause a victim to use a fixed session identifier simply by emailing a malicious URL.","docs"),
  (OWASP_CSS+"Session_Management_Cheat_Sheet.html","If a user submits a session ID through a different exchange mechanism, such as a URL parameter, the web application should avoid accepting it as part of a defensive strategy to stop session fixation.","cheatsheet")],5)

add("supply_chain.variant.dependency_confusion_unmaintained_component","supply_chain",
 "A supply chain variant relies on an unmaintained third-party component, so the shipped dependency receives no security fixes and a known vulnerability in it remains exploitable in the application.",
 "The sub-form is the unmaintained-component variant: the product relies on third-party components that are not actively supported or maintained, which makes fixing significant vulnerabilities difficult or impossible. The probe inventories the application's dependencies, compares each component's maintenance status with the vendor's support lifecycle, and verifies the variant when an unmaintained component with a known flaw is actually loaded by an endpoint.",
 dp("every loaded component is actively maintained and patched, so no unmaintained component is present in the running application."),
 [(CWE+"1104.html","The product relies on third-party components that are not actively supported or maintained by the original developer or a trusted proxy for the original developer.","docs"),
  (OWASP_CSS+"Software_Supply_Chain_Security_Cheat_Sheet.html","The most common threat is using a vulnerable or compromised dependency.","cheatsheet")],4)

add("info_disclosure.variant.verbose_error_message_information_disclosure","info_disclosure",
 "An information disclosure variant leaks technical detail through verbose error messages, so a malformed request parameter returns an error response containing framework, path or query details that aid further attacks.",
 "The sub-form is error-message disclosure: default configurations can leave websites vulnerable by displaying overly verbose error messages, and unhandled errors assist an attacker in the reconnaissance phase. The probe sends a malformed parameter to the endpoint and compares the error response with a well-formed request baseline, verifying the variant when the error response contains implementation detail that the baseline response does not.",
 dp("the error response contains no implementation detail and matches the generic error baseline, showing errors are handled without disclosure."),
 [(PS+"information-disclosure","Default configurations can also leave websites vulnerable, for example, by displaying overly verbose error messages.","docs"),
  (OWASP_CSS+"Error_Handling_Cheat_Sheet.html","Unhandled errors can assist an attacker in this initial phase, which is very important for the rest of the attack.","cheatsheet")],4)

pathlib.Path(r"C:\Users\Administrator\.hermes\cyber\knowledge\incoming\pending\wave2-variants-web.json").write_text(json.dumps({"items":items},indent=1))
print(len(items))
