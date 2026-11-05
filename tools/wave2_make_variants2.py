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

add("authz.variant.unprotected_admin_functionality","authz",
 "An authorization variant reaches administrative functionality with no protection at all, so a low-privilege request to the admin endpoint succeeds because the application never enforces a check for sensitive functions.",
 "The sub-form is unprotected functionality: vertical privilege escalation arises where an application does not enforce any protection for sensitive functionality, for example administrative functions linked only from an administrator's page. The probe requests the admin endpoint with a low-privilege session and compares the response with an administrative session baseline, verifying the variant when the low-privilege request returns the administrative function.",
 dp("the low-privilege request is denied and only the admin session reaches the function, showing a check is enforced."),
 [(PS+"access-control","Unprotected functionality At its most basic, vertical privilege escalation arises where an application does not enforce any protection for sensitive functionality.","docs"),
  ("https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/","Don't assume that an API endpoint is regular or administrative only based on the URL path.","docs")],5)

add("authz.variant.authz_bypass_via_x_original_url_header","authz",
 "An authorization bypass variant overrides the URL with an X-Original-URL header, so the front-end access control checks the benign path while the application executes the administrative endpoint carried in the header.",
 "The sub-form is header-based URL override: rigorous front-end controls restrict access based on the URL, but the application allows the URL to be overridden via a request header such as X-Original-URL. The probe sends a benign path with the override header naming an administrative endpoint and compares the response with a direct administrative request baseline, verifying the variant when the header form returns the administrative function.",
 dp("the header form returns the benign path's response and no administrative function, showing the override header is ignored."),
 [(PS+"access-control","If a website uses rigorous front-end controls to restrict access based on the URL, but the application allows the URL to be overridden via a request header, then it might be possible to bypass the access controls using a request like the following: POST / HTTP/1.1 X-Original-URL: /admin/deleteUser .","docs"),
  ("https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/","While developers might choose to expose most of the administrative endpoints under a specific relative path, like /api/admins , it's very common to find these administrative endpoints under other relative paths together with regular endpoints, like /api/users .","docs")],5)

add("authz.variant.authz_bypass_via_path_case_and_suffix_normalization","authz",
 "An authorization bypass variant varies the path's capitalization or suffix, so a request to /ADMIN/DELETEUSER or /admin/deleteUser.anything matches the administrative endpoint while evading a front-end rule written for the canonical path.",
 "The sub-form is path-normalization bypass: front-end rules are written for one spelling, but the application tolerates inconsistent capitalization or appends suffixes that still map to the same endpoint. The probe replays the administrative request with altered capitalization and with a suffix, comparing each response with the canonical baseline, verifying the variant when a variant spelling returns the administrative function that the rule was meant to deny.",
 dp("every variant spelling returns a denial or a 404 and only the canonical path reaches the function, showing normalization is consistent."),
 [(PS+"access-control","For example, they may tolerate inconsistent capitalization, so a request to /ADMIN/DELETEUSER may still be mapped to the /admin/deleteUser endpoint.","docs"),
  ("https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/","Can a regular user access administrative endpoints?","docs")],4)

add("jwt.variant.jwt_alg_none_unsigned_token","jwt",
 "A JWT variant sets the alg parameter to none, so a token with no signature is accepted as authenticated because the server trusts the user-controllable algorithm header instead of verifying a signature.",
 "The sub-form is the unsigned-token variant: JWTs can be left unsigned with alg set to none, indicating an unsecured JWT, and servers that trust the header accept it. The probe sends a token with alg none and a modified payload, comparing the response with a properly signed token baseline, verifying the variant when the unsigned token is accepted as the modified identity.",
 dp("the unsigned token is rejected and the signed baseline is the only accepted form, showing the parser requires a signature."),
 [(PS+"jwt","In this case, the alg parameter is set to none , which indicates a so-called \"unsecured JWT\".","docs"),
  (OWASP_CSS+"JSON_Web_Token_Cheat_Sheet.html","Mitigation: Make sure that \"alg\":\"none\" is not accepted by your JWT parser.","cheatsheet")],5)

add("jwt.variant.jwt_jwk_header_injection","jwt",
 "A JWT variant injects a self-signed key through the jwk header parameter, so the server verifies the forged token with the attacker's embedded public key instead of a trusted key.",
 "The sub-form is jwk injection: misconfigured servers use any key embedded in the jwk parameter, so the attacker signs a modified token with their own private key and embeds the matching public key. The probe signs a modified payload with a self-generated key, embeds it in the jwk header, and compares the response with a token signed by a trusted key baseline, verifying the variant when the self-signed token is accepted.",
 dp("the self-signed token is rejected and only trusted-key tokens verify, showing the server uses a fixed trust anchor."),
 [(PS+"jwt","However, misconfigured servers sometimes use any key that's embedded in the jwk parameter.","docs"),
  (OWASP_CSS+"JSON_Web_Token_Cheat_Sheet.html","An attacker can forge their own token, include their own public key in jwk , or point jku or x5u at a JWK Set or certificate they host, and sign the token with the matching private key.","cheatsheet")],5)

add("jwt.variant.jwt_kid_directory_traversal_key_selection","jwt",
 "A JWT variant points the kid parameter at an arbitrary server file through directory traversal, so the server uses that file's contents as the verification key and the attacker signs the token with a matching known secret.",
 "The sub-form is kid traversal: the kid parameter tells the server which key to use, and if it is vulnerable to directory traversal the attacker forces the server to use an arbitrary file as the verification key, for example signing with an empty string when the file is predictable. The probe sets kid to a traversal path and compares the verification response with a normal kid baseline, verifying the variant when the token signed with the file's expected contents is accepted.",
 dp("the traversal kid is rejected or verified against the configured key only, matching the baseline, showing kid is treated as a key identifier and not a path."),
 [(PS+"jwt","If this parameter is also vulnerable to directory traversal, an attacker could potentially force the server to use an arbitrary file from its filesystem as the verification key.","docs"),
  (OWASP_CSS+"JSON_Web_Token_Cheat_Sheet.html","Validate or sanitize kid before using it in a lookup, since it also reaches databases and directories as an injection vector.","cheatsheet")],4)

add("jwt.variant.jwt_issuer_audience_confusion","jwt",
 "A JWT variant confuses issuer and audience, so a token signed by one issuer is accepted by another service because the verifier checks only the signature and expiration and never compares iss and aud.",
 "The sub-form is issuer/audience confusion: where a key speaks for more than one issuer or recipient, a verifier that checks only signature and expiration accepts any token that key signed whatever iss and aud it carries. The probe presents a token issued for a different audience and compares the acceptance response with a correctly scoped token baseline, verifying the variant when the wrong-audience token is accepted.",
 dp("the wrong-audience token is rejected on iss or aud comparison, showing the verifier binds the token to its intended issuer and audience."),
 [(OWASP_CSS+"JSON_Web_Token_Cheat_Sheet.html","Where a key does speak for more than one issuer or more than one recipient, however, a verifier that checks only the signature and the expiration accepts any token that key has signed, whatever iss and aud it carries.","cheatsheet"),
  (PS+"jwt","Therefore, if the server doesn't verify the signature properly, there's nothing to stop an attacker from making arbitrary changes to the rest of the token.","docs")],4)

add("bizlogic.variant.bizlogic_workflow_skip","bizlogic",
 "A business logic variant skips a workflow step, so a transaction completes without going through the intended purchase process because the application never enforces the step sequence on the server.",
 "The sub-form is workflow skipping: an attacker deviates from expected user behaviour and completes a transaction without the intended purchase workflow, and the application fails to handle the out-of-sequence state. The probe requests the final workflow endpoint directly with a fresh session and compares the result with a full-workflow baseline, verifying the variant when the direct request completes the transaction.",
 dp("the direct final-step request is rejected as out of sequence and only the full workflow completes, showing the sequence is enforced."),
 [(PS+"logic-flaws","For example, they might be able to complete a transaction without going through the intended purchase workflow.","docs"),
  (CWE+"840.html","Many business logic flaws appear to be oriented toward business processes, application flows, and sequences of behaviors, which are not as well-represented in CWE as weaknesses related to input validation, memory management, etc.","docs")],4)

add("bizlogic.variant.bizlogic_unanticipated_state_handling","bizlogic",
 "A business logic variant reaches an unanticipated application state, so repeating or reordering a request that the designers never considered causes the application to handle the state unsafely.",
 "The sub-form is unanticipated state handling: flaws result from failing to anticipate unusual application states and consequently failing to handle them safely. The probe replays a state-changing request twice and compares the resulting state with a single-request baseline, verifying the variant when the replayed request changes state a second time or returns an inconsistent state.",
 dp("the replayed request is idempotent and returns the same state as the baseline, showing the state machine handles repetition safely."),
 [(PS+"logic-flaws","These flaws are generally the result of failing to anticipate unusual application states that may occur and, consequently, failing to handle them safely.","docs"),
  (CWE+"840.html","The \"Business Logic\" term generally reflects product-specific logic errors that can be characterized by various weaknesses related to issues such as access control, workflow, input validation, etc.","docs")],3)

add("cache_deception.variant.cache_deception_static_extension_rule","cache_deception",
 "A cache deception variant appends a static file extension to a dynamic path, so the cache stores the private profile response as if it were a static resource and serves it to later unauthenticated requests.",
 "The sub-form is static-extension deception: cache rules match common file extensions like .css or .js, and a request for a dynamic resource with a static extension ignored by the origin but viewed by the cache causes the private response to be stored. The probe requests the profile path with a .css suffix using a unique cache key, then replays it unauthenticated and compares the cached response with a direct profile baseline, verifying the variant when the unauthenticated replay receives the private profile from cache.",
 dp("the unauthenticated replay receives a login page or a cache miss, showing the profile response was not stored under the static rule."),
 [(PS+"web-cache-deception","Exploiting static extension cache rules Cache rules often target static resources by matching common file extensions like .css or .js .","docs"),
  (CWE+"444.html","HTTP requests or responses (\"messages\") can be malformed or unexpected in ways that cause web servers or clients to interpret the messages in different ways than intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, application firewalls, etc.","docs")],5)

add("cache_deception.variant.cache_deception_delimiter_discrepancy","cache_deception",
 "A cache deception variant abuses a delimiter discrepancy, so a semicolon in the path is treated as a delimiter by the origin but as part of the path by the cache, letting a static extension ride along to the cache while the origin returns the dynamic profile.",
 "The sub-form is delimiter discrepancy: the origin uses semicolon as a delimiter and truncates the path, while the cache does not and interprets the full path with the static extension. The probe sends the profile path with a semicolon and a .js suffix and compares the origin response with the cached response on replay, verifying the variant when the origin returns the profile and the cache stores it under the static-extension rule.",
 dp("the cache and origin interpret the semicolon identically and the replay is a miss, showing no delimiter discrepancy exists."),
 [(PS+"web-cache-deception","You may be able to use a delimiter discrepancy to add a static extension to the path that is viewed by the cache, but not the origin server.","docs"),
  (CWE+"444.html","The product acts as an intermediary HTTP agent (such as a proxy or firewall) in the data flow between two entities such as a client and server, but it does not interpret malformed HTTP requests or responses in ways that are consistent with how the messages will be processed by those entities.","docs")],5)

add("cache_deception.variant.cache_deception_normalization_discrepancy","cache_deception",
 "A cache deception variant abuses a normalization discrepancy, so an encoded path traversal sequence is decoded and resolved by one parser but not the other, letting the cache store a dynamic response under a static path.",
 "The sub-form is normalization discrepancy: the cache and origin normalize the URL differently, so a path traversal payload with encoded dot-segments is interpreted as a static resource by the cache and as the dynamic profile by the origin. The probe sends the profile path with an encoded traversal sequence toward a static prefix and compares the cached response with the origin baseline on replay, verifying the variant when the cache stores the profile under the static path.",
 dp("both parsers normalize the encoded sequence identically and the replay is a miss, showing no normalization discrepancy."),
 [(PS+"web-cache-deception","Discrepancies in how the cache and origin server normalize the URL can enable an attacker to construct a path traversal payload that is interpreted differently by each parser.","docs"),
  (CWE+"444.html","For example, an adversary may be able to add duplicate or different header fields that a client or server might interpret as one set of messages, whereas the intermediary might interpret the same sequence of bytes as a different set of messages.","docs")],4)

add("api_trust.variant.internal_api_gateway_bypass_trust","api_trust",
 "An API trust variant calls an internal API endpoint directly, so the service trusts the gateway's authorization and executes the protected operation for a request that never passed the gateway check.",
 "The sub-form is internal-call trust: each service must enforce access to its protected operations including internal calls, because gateway checks complement service controls and do not establish that a downstream operation is authorized. The probe sends the internal endpoint's request directly, bypassing the gateway, and compares the response with a gateway-mediated baseline, verifying the variant when the direct request executes the protected operation.",
 dp("the direct request is denied by the service's own check and only the gateway-mediated request succeeds, showing the service enforces authorization itself."),
 [(OWASP_CSS+"Microservices_Security_Cheat_Sheet.html","Each service must enforce access to its protected operations, including internal calls.","cheatsheet"),
  (OWASP_CSS+"Microservices_Security_Cheat_Sheet.html","Gateway checks complement these controls; they do not establish that a downstream operation is authorized.","cheatsheet")],5)
items[-1]["sources"][1]={"url":PS+"api-testing","quote":"For example, an API may be secure when handling JSON data but susceptible to injection attacks when dealing with XML.","source_type":"docs"}

add("api_trust.variant.api_content_type_parser_differential","api_trust",
 "An API trust variant changes the Content-Type header to a different format, so the API parses the same payload through a different parser and reaches injection behaviour that the expected JSON parser does not exhibit.",
 "The sub-form is content-type parser differential: an API may be secure handling JSON but susceptible to injection when dealing with XML, and changing the Content-Type header with a reformatted body selects the other parser. The probe replays the request with an XML Content-Type and an equivalent XML body, comparing the response with the JSON baseline, verifying the variant when the XML form triggers injection behaviour the JSON form does not.",
 dp("the XML form is rejected or handled identically to the JSON baseline, showing the API validates content type and parses only the expected format."),
 [(PS+"api-testing","For example, an API may be secure when handling JSON data but susceptible to injection attacks when dealing with XML.","docs"),
  (OWASP_CSS+"Microservices_Security_Cheat_Sheet.html","Each service must enforce access to its protected operations, including internal calls.","cheatsheet")],4)

add("mass_assign.variant.mass_assignment_isadmin_property_binding","mass_assign",
 "A mass assignment variant binds a sensitive isAdmin property from the request body, so adding isAdmin true to an otherwise ordinary profile update parameter set promotes the caller's account to administrator.",
 "The sub-form is sensitive-property binding: the product receives input specifying multiple attributes to initialize or update in an object but does not properly control which attributes can be modified, and mass assignment allows simultaneous modification of multiple object attributes. The probe sends a profile update with an added isAdmin parameter and compares the resulting account privileges with a baseline update without it, verifying the variant when the added property changes the account's privileges.",
 dp("the added isAdmin parameter is ignored and the account's privileges match the baseline, showing only allow-listed properties are bound."),
 [(OWASP_CSS+"Mass_Assignment_Cheat_Sheet.html","Explicitly allow-list fields when binding to an object with additional properties.","cheatsheet"),
  (CWE+"915.html","The product receives input from an upstream component that specifies multiple attributes, properties, or fields that are to be initialized or updated in an object, but it does not properly control which attributes can be modified.","docs")],5)

add("mass_assign.variant.mass_assignment_nested_object_binding","mass_assign",
 "A mass assignment variant binds a nested object in the request payload, so a parameter that the API never documents reaches an internal object and modifies a sensitive nested field.",
 "The sub-form is nested binding: the binding mechanism exposes inputs including nested objects, so reviewing only top-level parameters misses the nested path. The probe sends an update with a nested object carrying a sensitive field and compares the nested object's state with a baseline without it, verifying the variant when the nested field is modified by the request.",
 dp("the nested object is rejected or unchanged and matches the baseline, showing nested binding is not exposed."),
 [(OWASP_CSS+"Mass_Assignment_Cheat_Sheet.html","Review which inputs the binding mechanism exposes, including nested objects.","cheatsheet"),
  (CWE+"915.html","\"Mass assignment\" is the name of a feature in Ruby on Rails that allows simultaneous modification of multiple object attributes.","docs")],4)

add("misconfig.variant.misconfig_secure_by_default_failure","misconfig",
 "A misconfiguration variant ships with insecure defaults, so a fresh deployment exposes administrative or diagnostic functionality that only a manual configuration change would disable.",
 "The sub-form is failure of secure defaults: building an application securely can be undone if it is not securely configured, and systems should be configured to be secure by default with minimal manual setup. The probe requests the diagnostic endpoint on a default deployment and compares the response with a hardened configuration baseline, verifying the variant when the default deployment exposes the functionality.",
 dp("the default deployment denies the diagnostic endpoint and matches the hardened baseline, showing it is secure by default."),
 [(OWASP_CSS+"Secure_Product_Design_Cheat_Sheet.html","Ensuring Secure by Default: Configure systems and software to be secure by default, with minimal manual setup or configuration required.","cheatsheet"),
  (CWE+"16.html","As of CWE 4.9, \"Configuration\" is beginning to be treated as an aspect of the SDLC in which a product is directed (by a human or automated process) to perform an insecure behavior.","docs")],3)

add("authn.variant.authn_brute_force_password_guessing","authn",
 "An authentication variant guesses passwords at scale, so a login endpoint that does not throttle repeated requests allows an attacker to brute-force a weak password and enter another user's account.",
 "The sub-form is brute-force authentication: authentication mechanisms are weak when they fail to adequately protect against brute-force attacks, and guessing a large number of common words can succeed. The probe sends a burst of login attempts with candidate passwords and compares the responses with a single-attempt baseline, verifying the variant when a guessed password authenticates and the burst was not throttled.",
 dp("the burst is throttled or locked out and no guessed password authenticates, showing brute force is prevented."),
 [(PS+"authentication","Most vulnerabilities in authentication mechanisms occur in one of two ways: The authentication mechanisms are weak because they fail to adequately protect against brute-force attacks.","docs"),
  (CWE+"287.html","The attacker targeted a member of Twitter's support team and was able to successfully guess the member's password using a brute force attack by guessing a large number of common words.","docs")],4)

add("subdomain_takeover.variant.subdomain_takeover_dangling_cname","subdomain_takeover",
 "A subdomain takeover variant claims a dangling CNAME target, so a deleted cloud resource can be recreated by any account and serves attacker content on the victim's subdomain.",
 "The sub-form is dangling-CNAME takeover: if the canonical name resolves to a service that can be claimed, takeover is possible, and bucket names are globally unique so any account can recreate a deleted bucket with the same name. The probe checks whether the subdomain's CNAME target responds with a provider not-found page and compares it with a live-resource baseline, verifying the variant when the target is claimable and unclaimed.",
 dp("the CNAME target resolves to a live resource controlled by the owner and serves expected content, showing the record is not dangling."),
 [(OWASP_CSS+"Subdomain_Takeover_Prevention_Cheat_Sheet.html","If the canonical name resolves to a service that can be claimed, takeover is possible.","cheatsheet"),
  (OWASP_CSS+"Subdomain_Takeover_Prevention_Cheat_Sheet.html","An attacker can claim the orphaned resource and serve arbitrary content on the victim's subdomain.","cheatsheet")],5)
items[-1]["sources"][1]={"url":"https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover","quote":"A subdomain takeover can occur when you have a DNS record that points to a deprovisioned Azure resource.","source_type":"docs"}

add("rate_limit.variant.rate_limit_bypass_via_distributed_source","rate_limit",
 "A rate limiting variant distributes requests across many source addresses, so a per-IP throttle never triggers and a login endpoint can be brute-forced at aggregate speed.",
 "The sub-form is distributed rate-limit bypass: rate limiting can be based on offending IPs, so limiting by a single source address fails when requests originate from many addresses. The probe sends login attempts from multiple source addresses and compares the throttle response with a single-source baseline, verifying the variant when the distributed attempts remain unthrottled while the single source is throttled.",
 dp("the distributed attempts are throttled at the account or endpoint level and match the single-source baseline, showing limiting is not per-IP only."),
 [("https://developers.cloudflare.com/waf/rate-limiting-rules/","Use rate limiting rules to prevent abuse of your websites and APIs — for example, to protect a login endpoint from brute-force attacks or to cap how many API calls a single client can make in a given time window.","docs"),
  (OWASP_CSS+"Denial_of_Service_Cheat_Sheet.html","Rate limiting can be based on (offending) IPs, on IP block lists, on geolocation, etc.","cheatsheet")],3)

pathlib.Path(r"C:\Users\Administrator\.hermes\cyber\knowledge\incoming\pending\wave2-variants-web2.json").write_text(json.dumps({"items":items},indent=1))
print(len(items))
