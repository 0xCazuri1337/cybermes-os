import json, os, re

BASE = 'C:/Users/Administrator/.hermes/cyber/research/web_improve_2026-11-04/candidates'
OUT = 'C:/Users/Administrator/.hermes/cyber/research/web_improve_2026-11-04/items'
os.makedirs(OUT, exist_ok=True)

def load(cid):
    return json.load(open(f'{BASE}/{cid}.json', encoding='utf-8'))

def q(cid, si, ii):
    d = load(cid)
    return d[si]['url'], d[si]['candidates'][ii]

# Common body/disproof scaffolding helpers
def body_txt(test_steps, context):
    return (f"{context} Test procedure: {test_steps} Record the request, the response status, "
            f"the relevant header or parameter values, and the baseline response for a legitimate "
            f"caller before and after the probe so the differential is visible. Compare the probe "
            f"response against the baseline and verify whether the protected behaviour occurred.")

def disproof_txt(false_condition, distinguish):
    return (f"Refuted when {false_condition} The distinguishing check is {distinguish} "
            f"If that check shows the protected behaviour did not occur for the probe request, "
            f"the claim does not hold for this endpoint.")

# Each spec: (kind, slug, claim, body, disproof, [(src_idx, cand_idx), (src_idx, cand_idx)])
SPECS = {}

# ---------------- OTP ----------------
# OWASP idx0, NIST idx1 in otp.json
SPECS['otp'] = [
 ("test", "otp_replay_after_successful_verification",
  "A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.",
  body_txt("request a legitimate OTP for a test account, verify it once and record the success response, then replay the identical OTP code in a second verification request and compare the response status and session state against the first. Also request a resend and check whether the old code still verifies after the new code is issued.",
           "OWASP requires OTPs to be single use and invalidated on successful verification, which makes replay the defining probe."),
  disproof_txt("the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies",
               "the response to the replayed code versus the response to a fresh code issued for the same account"),
  [(0,22),(1,40)]),
 ("validation", "otp_attempt_limit_online_guessing",
  "An OTP verification endpoint with no strict attempt limit per account allows online guessing of a short numeric one-time code within its validity window.",
  body_txt("issue one OTP code for a test account, then submit a sequence of incorrect codes for that same account in a single validity window and count how many verification attempts the endpoint accepts before it locks or expires the code. Compare the number of accepted attempts against the code space implied by the code length and record the response for each attempt.",
           "A short numeric OTP has a small keyspace, so the attempt limit is the only thing standing between the endpoint and online guessing."),
  disproof_txt("the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures",
               "the count of accepted incorrect-code attempts in one validity window for the same account"),
  [(0,23),(1,28)]),
 ("variant", "otp_resend_overwrites_old_code",
  "An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.",
  body_txt("request one OTP code for a test account and record it, then trigger resend repeatedly and collect each newly issued code. Verify the oldest collected code after the newest code has been issued and compare the response with a code that was never issued for the account.",
           "Overwrite-on-resend is the control that keeps only one live code per account at any moment."),
  disproof_txt("the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time",
               "verification of the oldest collected code after a resend, compared with a never-issued code"),
  [(0,21),(1,28)]),
]

# ---------------- CMD ----------------
# PortSwigger idx0, CWE idx1
SPECS['cmd'] = [
 ("test", "cmd_echo_marker_inband",
  "An in-band OS command injection exists when a shell metacharacter in a parameter causes an injected echo marker string to appear in the HTTP response body.",
  body_txt("send a baseline request with a benign product identifier and record the response, then resend the same request with a command separator followed by an echo of a unique marker string inserted in the same parameter. Compare the response body for the marker and for the trailing original argument being executed as a command.",
           "The echo marker is the standard in-band confirmation that the injected command executed, because the separator chains it after the intended command."),
  disproof_txt("the marker string does not appear in the response and the trailing argument is not executed as a command, so the parameter is treated as data rather than shell syntax",
               "the presence of the unique echo marker in the response body for the probe request but not for the baseline request"),
  [(0,10),(1,5)]),
 ("validation", "cmd_blind_time_delay_confirmation",
  "A blind OS command injection is confirmed when an injected ping command measurably delays the HTTP response time compared with the baseline request to the same endpoint.",
  body_txt("measure the response time of several baseline requests to the endpoint, then send the same request with an injected ping to the loopback address with a fixed packet count and measure the response time again. Compare the median probe time against the median baseline time and repeat with a zero-count control.",
           "Time delay is the blind confirmation channel when the application never returns command output in the response."),
  disproof_txt("the probe response time is indistinguishable from the baseline response time across repetitions, so the injected command did not execute",
               "the median response time of the ping probe versus the median baseline response time for the identical request"),
  [(0,17),(1,3)]),
 ("variant", "cmd_backtick_inline_execution_unix",
  "On Unix systems a command injection variant uses backtick or dollar-parenthesis inline execution inside the original command, so the injected command runs as part of the argument rather than as a chained command.",
  body_txt("send a baseline request and record the response, then embed the echo marker inside backticks and inside dollar-parentheses in the same parameter in two separate probe requests. Compare each probe response for the marker and note which syntax executed, keeping the rest of the request identical.",
           "Inline execution is a distinct sub-form because it does not need a command separator and survives where separators are filtered."),
  disproof_txt("neither the backtick form nor the dollar-parenthesis form produces the echo marker in the response, so inline execution syntax is not interpreted by the shell",
               "the echo marker in the response to the backtick probe and to the dollar-parenthesis probe versus the baseline response"),
  [(0,20),(1,4)]),
 ("variant", "cmd_out_of_band_dns_exfiltration",
  "An out-of-band OS command injection variant encodes command output into a DNS lookup to an attacker-controlled domain, confirming execution even when the HTTP response never shows command output.",
  body_txt("send a baseline request, then send the same request with an injected nslookup to a unique subdomain under a domain the tester controls, and watch for the DNS query arriving. Repeat with the command output embedded in the lookup name and compare which queries are observed.",
           "Out-of-band confirmation works where both in-band output and response timing are unavailable, at the cost of requiring DNS egress."),
  disproof_txt("no DNS query for the unique subdomain is observed after the probe request, so the injected nslookup command did not execute on the server",
               "the presence or absence of the unique attacker-domain DNS query after the probe request measured against the baseline window"),
  [(0,19),(1,5)]),
]

# ---------------- MISCONFIG (manual Top10 + CWE + OWASP design) ----------------
SPECS['misconfig'] = 'MANUAL'

# ---------------- AUTHZ ----------------
SPECS['authz'] = [
 ("test", "authz_admin_url_direct_request_low_privilege",
  "A vertical authorization failure is proven when a low-privilege authenticated user receives a successful response for an administrative function URL that is only linked from the administrator interface.",
  body_txt("record the administrative URL from the administrator interface, authenticate as a low-privilege test user, and request that URL directly with the low-privilege session. Compare the response status and body with the same request made as an administrator and with a non-existent URL as a control.",
           "Unprotected functionality is the most basic vertical privilege escalation, because the URL is reachable by anyone who can guess or discover it."),
  disproof_txt("the low-privilege request is denied with 401 or 403 while the administrator request succeeds, so the function is protected server-side",
               "the response status for the identical administrative URL under the low-privilege session versus the administrator session"),
  [(0,30),(1,3)]),
 ("validation", "authz_parameter_based_role_tampering",
  "An authorization check that trusts a user-controllable parameter such as a role flag in the request is bypassable by changing that parameter value to an administrative one.",
  body_txt("authenticate as a low-privilege test user and record the baseline response for a protected function, then resend the identical request with the role parameter changed to the administrative value. Compare the response status and the resulting privileges against the baseline and against a request with a random parameter value.",
           "Parameter-based access control stores the decision in a location the user controls, so the probe is a straight value substitution."),
  disproof_txt("the tampered parameter value is ignored or rejected and the response matches the low-privilege baseline, so the decision is made server-side from the session",
               "the response for the tampered role parameter versus the response for the original role parameter under the same session"),
  [(0,38),(1,3)]),
 ("variant", "authz_url_override_header_bypass",
  "An authorization variant overrides the requested URL through a non-standard header such as X-Original-URL, bypassing front-end controls that restrict access by URL.",
  body_txt("send a baseline request to a permitted URL and record the response, then resend the same request with an X-Original-URL header naming a restricted administrative path. Compare the response body and status with a direct request to the restricted path and with a request carrying an unrelated override header.",
           "Header override is a distinct sub-form because the front-end and the back-end disagree about which URL the request targeted."),
  disproof_txt("the override header is ignored and the response matches the permitted-URL baseline, so the back-end routes on the actual request URL",
               "the response to the header-override request versus the response to a direct request for the restricted path"),
  [(0,43),(1,6)]),
 ("variant", "authz_http_method_substitution",
  "An authorization variant substitutes a different HTTP method on a restricted URL, bypassing platform-layer controls that only restrict the method they were configured for.",
  body_txt("record the response of the restricted action using the method the platform rule blocks, then resend the identical request using a different HTTP method that the application also accepts for the same action. Compare the responses and confirm whether the action performed despite the platform restriction.",
           "Method substitution exploits the gap between the method the control was written for and the methods the application tolerates."),
  disproof_txt("the substituted method is rejected or performs no action and the response matches the blocked-method baseline, so the control covers every accepted method",
               "the response and the resulting state change for the substituted-method request versus the configured-method request"),
  [(0,44),(1,3)]),
 ("variant", "authz_url_matching_discrepancy_case_and_slash",
  "An authorization variant exploits URL-matching discrepancies such as case differences or a trailing slash, where the access control treats two spellings as different endpoints but the application maps them to the same one.",
  body_txt("record the response for the canonical spelling of a restricted endpoint under a low-privilege session, then request the same endpoint with changed capitalization and again with a trailing slash appended. Compare each response with the canonical response and with a genuinely different endpoint as a control.",
           "Normalization discrepancies are a distinct sub-form because the control and the router normalize the path differently."),
  disproof_txt("the case-changed and trailing-slash spellings are denied exactly like the canonical spelling, so the control and the router normalize identically",
               "the response status for the altered-spelling requests under the low-privilege session versus the canonical-spelling request"),
  [(0,46),(1,3)]),
]

# ---------------- JWT ----------------
SPECS['jwt'] = [
 ("test", "jwt_unsigned_none_alg_accepted",
  "A JWT verifier that accepts a token with alg set to none and no signature proves the signature is not verified at all, because an unsigned token with arbitrary claims is accepted as authentic.",
  body_txt("take a legitimate token issued by the server and record the baseline authenticated response, then construct an unsigned token with the same claims structure and an elevated claim value and present it in an otherwise identical request. Compare the response status and the effective privileges against the baseline and against a token with a random signature.",
           "The none algorithm is the cleanest falsifiable test because no secret is involved: acceptance can only mean the signature check was skipped."),
  disproof_txt("the unsigned token is rejected with the same status as a token with a random signature, so the verifier requires a valid signature",
               "the response to the unsigned token versus the response to a random-signature token in otherwise identical requests"),
  [(0,53),(1,3)]),
 ("validation", "jwt_decode_without_verify_accepting_arbitrary_signature",
  "A JWT implementation that accepts arbitrary signatures proves it decodes the token without verifying the signature, so a tampered payload is trusted as if it were signed by the server.",
  body_txt("decode a legitimate token and record the baseline response for its claims, then modify a claim value in the payload, re-encode the token with an arbitrary signature, and replay it. Compare the response and the effective claim values against the baseline and against the original token.",
           "Accepting an arbitrary signature is the decisive test for the decode-instead-of-verify error, because the attacker controls the signature completely."),
  disproof_txt("the token with the arbitrary signature is rejected while the original token succeeds, so the server verifies the signature before trusting the claims",
               "the response to the arbitrary-signature token versus the response to the original token with identical claims"),
  [(0,44),(1,3)]),
 ("variant", "jwt_jwk_header_key_injection",
  "A JWT variant injects the verification key through the jwk header parameter, so a token signed with an attacker-generated private key verifies against the attacker-supplied public key embedded in the token itself.",
  body_txt("generate a key pair, sign a modified token with the private key, embed the public key in the jwk header parameter, and present it in an otherwise identical request. Compare the response against a token signed with the same key but without the jwk header and against the original server token.",
           "Header key injection is a distinct sub-form because the verifier is tricked into trusting a key the attacker chose, rather than the server key being weak or skipped."),
  disproof_txt("the token is rejected unless it is signed by a key the server configured, so embedded header keys are not trusted",
               "the response to the jwk-embedded token versus the response to the same token presented without the jwk header"),
  [(0,71),(1,32)]),
 ("variant", "jwt_algorithm_confusion_rs_to_hs",
  "A JWT algorithm confusion variant downgrades an asymmetric RS256 token to an HMAC HS256 token, using the server public key as the HMAC secret so the attacker can forge a valid signature without the private key.",
  body_txt("obtain the server public key, change the algorithm header from RS256 to HS256, and re-sign the modified payload using the public key bytes as the HMAC secret. Present the forged token in an otherwise identical request and compare the response against the original RS256 token and against an HS256 token signed with a random secret.",
           "Algorithm confusion is a distinct sub-form because the signature algorithm is taken from attacker-controlled header input instead of server configuration."),
  disproof_txt("the downgraded token is rejected because the server pins the expected algorithm and key type, so key type confusion is not possible",
               "the response to the HS256 token signed with the public key versus the response to an HS256 token signed with a random secret"),
  [(0,48),(1,3)]),
 ("variant", "jwt_kid_path_traversal_key_selection",
  "A JWT variant abuses the kid header parameter to select a key file through path traversal, steering the verifier to an attacker-controlled or empty key it can then sign for.",
  body_txt("record the baseline response for a legitimate token, then present tokens whose kid header contains a traversal sequence pointing at a file the tester controls, signed with the corresponding key for that file. Compare the responses against a token with a non-existent kid value and against the original token.",
           "kid injection is a distinct sub-form because the key selection itself becomes the injection point, separate from the signature algorithm."),
  disproof_txt("tokens with traversal kid values are rejected and only server-configured key identifiers are accepted, so key selection cannot be steered by the header",
               "the response to the traversal-kid token versus the response to a token with a random non-existent kid value"),
  [(0,66),(1,3)]),
 ("test", "jwt_brute_force_weak_signing_secret",
  "A JWT signing secret that is a well-known or default value is recoverable by offline brute force against a captured valid token, after which arbitrary forged tokens verify.",
  body_txt("capture a valid token issued by the server and record the baseline response, then run an offline dictionary attack against the token signature using a wordlist of well-known secrets. If a candidate secret is found, forge a token with an elevated claim signed with that secret and compare its response against the original token.",
           "Offline brute force is feasible because the signature is a deterministic function of the header, payload, and secret, so a captured token is a complete oracle."),
  disproof_txt("no candidate secret from the wordlist reproduces the signature, so the signing secret is not a well-known value",
               "reproduction of the captured token signature by a candidate secret, verified by forging a token that the server accepts"),
  [(0,59),(1,49)]),
]

# ---------------- BIZLOGIC ----------------
# bizlogic.json: PortSwigger idx0, CWE idx1
SPECS['bizlogic'] = [
 ("test", "bizlogic_skip_purchase_workflow_step",
  "A business logic flaw is proven when a transaction completes without going through the intended purchase workflow steps, such as payment or confirmation, and the resulting order is accepted.",
  body_txt("walk the intended purchase workflow for a test account and record the state after each step, then replay the final submission request directly, skipping the intermediate steps. Compare the resulting order state and the response against the full-workflow baseline and against a submission with invalid parameters.",
           "Workflow enforcement is the core business logic invariant, and skipping steps is the cleanest test because the server must reject out-of-order submissions."),
  disproof_txt("the skipped-step submission is rejected and no order is created, so the server enforces the workflow order",
               "the order state after a direct final-step submission versus the order state after the full intended workflow"),
  [(0,13),(1,2)]),
 ("validation", "bizlogic_negative_quantity_price_manipulation",
  "A business logic flaw is proven when a negative quantity or price parameter produces a credit or a reduced total, showing the server accepts values outside the intended domain.",
  body_txt("add a test item to the cart with a normal quantity and record the total as the baseline, then resubmit the same request with a negative quantity and then with a negative unit price. Compare the resulting totals and any credit applied against the baseline total.",
           "Domain validation on numeric parameters is where business rules most often go unenforced, because the type check passes while the value is impossible."),
  disproof_txt("negative quantities and prices are rejected or clamped to zero and the total never decreases below the baseline, so the domain is enforced server-side",
               "the cart total after a negative-quantity request versus the baseline cart total for the same item"),
  [(0,8),(1,2)]),
 ("variant", "bizlogic_excessive_trust_client_side_price",
  "A business logic variant trusts a client-supplied price or total, so editing the price field in the request changes what the server charges for the same item.",
  body_txt("start a checkout for a test item and record the server-quoted total as the baseline, then resubmit the identical checkout with the price parameter changed to a lower value. Compare the charged total and the order confirmation against the baseline.",
           "Client-side trust is a distinct sub-form because the arithmetic happens in the browser while the server merely records the result."),
  disproof_txt("the server recomputes the total from its own price data and ignores the submitted price, so the charged total matches the baseline",
               "the charged total for the edited-price request versus the server-quoted baseline total for the same item"),
  [(0,8),(1,6)]),
 ("variant", "bizlogic_replay_coupon_single_use",
  "A business logic variant replays a single-use coupon or voucher across multiple orders, showing the server does not track consumption of the benefit.",
  body_txt("apply a single-use coupon to a test order and record the discounted total as the baseline, then apply the identical coupon code to a second order for the same account. Compare the second discounted total against an order without the coupon and against a never-issued coupon code.",
           "Single-use redemption is a distinct sub-form because the flaw is a missing state transition rather than a missing input check."),
  disproof_txt("the second application of the coupon is rejected and the second order is charged at full price, so consumption is tracked server-side",
               "the discounted total of the second order using the same coupon versus the total without any coupon"),
  [(0,12),(1,2)]),
 ("variant", "bizlogic_forge_request_unconventional_input",
  "A business logic variant forges requests with unconventional input such as an unexpected currency or quantity unit, which the server processes under different rules than the intended ones.",
  body_txt("record the baseline response for a normal request in the primary currency, then resend the identical request with the currency changed to a minor unit and again with the quantity expressed in a different unit. Compare the resulting totals against the baseline and note whether the server converted or silently mispriced.",
           "Unconventional input is a distinct sub-form because the request is well-formed and in-domain, but outside the combinations the workflow was designed for."),
  disproof_txt("the unconventional currency and unit values are rejected or converted correctly and the total matches the baseline after conversion, so the server normalizes the input",
               "the resulting total for the minor-unit request versus the baseline total for the same purchase in the primary currency"),
  [(0,16),(1,7)]),
]

# ---------------- API_TRUST ----------------
# api_trust.json: PortSwigger api-testing idx0, OWASP microservices idx1
SPECS['api_trust'] = [
 ("test", "api_trust_cross_audience_token_replay",
  "An API trust boundary failure is proven when an access token minted for one audience is accepted by a sibling API, because the resource server is not validating the audience claim.",
  body_txt("obtain a legitimate token for audience A and record the baseline response from API A, then replay the identical token against API B without any other change. Compare the response status and data returned by API B against API B with no token and against API B with a token minted for its own audience.",
           "Cross-audience replay is the defining test for audience validation, because the token is genuine and only its intended target is wrong."),
  disproof_txt("API B rejects the token minted for audience A with 401 or 403 while accepting a token minted for its own audience, so the audience claim is validated",
               "the response from API B to the audience-A token versus the response from API B to an audience-B token"),
  [(0,8),(1,6)]),
 ("validation", "api_trust_client_credentials_reach_user_api",
  "An API trust boundary failure is proven when a machine-to-machine client credentials token reaches a user-scoped API path and returns user data, rather than being rejected as non-user.",
  body_txt("enumerate the token endpoint, obtain a client-credentials token for a service principal, and record its audience and scope. Then call a user-facing endpoint with only that token and compare the response against the same call with a user token and with no token.",
           "Service-to-service authentication is silent by design, so the test is whether the user-facing API can tell a program caller from a user caller."),
  disproof_txt("the service token is rejected at the user-facing endpoint with 401 or 403 where the user token succeeds, so the trust boundary is enforced",
               "the response from the user-facing endpoint to the service token versus the response to a user token for the same resource"),
  [(0,8),(1,8)]),
 ("variant", "api_trust_per_application_policy_mints_any_client",
  "An API trust variant mints a token for any registered client under a permissive per-application access policy, so a client the target never intended to authorize still receives a usable token.",
  body_txt("register a test client with no grant from the target application and request a token for it, recording the response. Compare the issuance against a client that holds an explicit grant and against a completely unregistered client identifier.",
           "Permissive per-application policy is a distinct sub-form because the failure is at issuance, not at the resource server validation step."),
  disproof_txt("the ungranted client is refused a token while the granted client succeeds, so issuance is grant-based",
               "the token issuance response for the ungranted client versus the response for the granted client"),
  [(0,7),(1,5)]),
 ("variant", "api_trust_forwarding_header_spoof_internal_caller",
  "An API trust variant spoofs a forwarding header that marks the caller as internal, causing an external request to be treated as a trusted internal service call.",
  body_txt("send a baseline external request to an internal-only endpoint and record the denial, then resend the identical request with the internal-caller forwarding header set. Compare the response status and data against the baseline and against a request with the header set to an external value.",
           "Forwarding-header trust is a distinct sub-form because the internal signal is carried in a header any external caller can set unless the gateway strips it."),
  disproof_txt("the spoofed forwarding header is stripped or ignored and the response matches the external baseline denial, so internal caller identity is not taken from the header",
               "the response to the request with the internal forwarding header versus the response to the identical request without it"),
  [(0,41),(1,21)]),
 ("variant", "api_trust_identity_propagation_forged_user_context",
  "An API trust variant forges propagated user context in a service-to-service call, so a receiving service accepts an asserted user identity that the calling service never authenticated.",
  body_txt("make a legitimate service-to-service call and record the user context the receiving service acts on, then resend the call with the propagated user identity changed to a different user. Compare the data returned and the actions performed against the original call and against a call with no propagated identity.",
           "Identity propagation is a distinct sub-form because the receiving service trusts an assertion about a user it never saw authenticate."),
  disproof_txt("the receiving service rejects or ignores the forged identity and acts on its own authenticated context, so propagated identity is verified not trusted",
               "the data returned for the forged-identity call versus the data returned for the original call with the genuine identity"),
  [(0,34),(1,13)]),
]

# ---------------- CACHE_DECEPTION ----------------
# cache_deception.json: PortSwigger idx0, CWE-444 idx1 (few candidates)
SPECS['cache_deception'] = [
 ("test", "cache_deception_static_path_trick_caches_private_response",
  "A web cache deception is proven when a request with a static-looking path extension causes the cache to store a dynamic private response, which a later anonymous request then retrieves from the cache.",
  body_txt("request a private endpoint normally and record the response and its cache headers as the baseline, then request the same endpoint with a static path extension appended and record the cache headers. Afterwards request the identical deceptive URL without credentials and compare the returned body against the private baseline.",
           "The static-path trick is the defining cache deception test because the cache classifies the request by its path shape while the origin serves dynamic content."),
  disproof_txt("the deceptive URL is not stored by the cache, or the later anonymous request returns a public response rather than the private body, so the private content was never cached",
               "the body returned to the anonymous request for the deceptive URL versus the private baseline body"),
  [(0,3),(1,3)]),
 ("test", "cache_deception_path_normalization_discrepancy",
  "A web cache deception variant is proven when a path normalization discrepancy between cache and origin makes the cache treat a dynamic response as a static resource worth caching.",
  body_txt("identify a dynamic endpoint and record the baseline response and cache behaviour, then send the same request with a normalization variant in the path such as a double slash, a dot segment, or an encoded character. Compare the cache headers of the variant response against the baseline and then retrieve the variant URL anonymously.",
           "Normalization discrepancy is the enabling condition for most cache deception, and it is testable by differential path spelling."),
  disproof_txt("the normalization variant is handled identically by cache and origin and the private response is not cached, so no discrepancy exists to exploit",
               "the cache headers of the normalization-variant response versus the cache headers of the baseline response for the same resource"),
  [(0,2),(1,4)]),
 ("variant", "cache_deception_cache_key_includes_no_user_identity",
  "A cache deception variant exploits a cache key that excludes user identity, so a response generated for one authenticated user is served to a different user from the cache.",
  body_txt("request a personalized endpoint as user A and record the response body, then request the identical URL as user B with a different session and compare the body. Repeat with a cache-busting query parameter to confirm whether the personalized body came from the cache or the origin.",
           "Excluding identity from the cache key is a distinct sub-form because the deception needs no path trick at all, only key collision across users."),
  disproof_txt("user B receives user B's own response rather than user A's cached body, so identity is part of the cache key or personalized responses are not cached",
               "the body returned to user B for the identical URL versus the body generated for user A"),
  [(0,18),(1,3)]),
 ("variant", "cache_deception_extension_based_cache_rule",
  "A cache deception variant exploits extension-based cache rules, where the cache stores any response whose path ends in a static extension even when the origin served dynamic private content.",
  body_txt("request a private resource with a static extension appended and record the cache headers, then fetch the same URL anonymously and compare the body with the private baseline. Repeat the pair with a different static extension and with no extension as controls.",
           "Extension-based rules are a distinct sub-form because the classification decision is made from the filename suffix the attacker controls."),
  disproof_txt("responses behind static extensions are not cached when they contain dynamic private content, so the cache rule is not purely extension-based",
               "the anonymous retrieval body for the extension URL versus the private baseline body, compared with the no-extension control"),
  [(0,25),(1,3)]),
 ("variant", "cache_deception_query_parameter_key_discrepancy",
  "A cache deception variant exploits a query parameter discrepancy where the cache ignores a parameter the origin uses to select personalized content, causing the personalized response to be cached under a shared key.",
  body_txt("request a personalized endpoint with the selecting query parameter set for user A and record the response, then request the same URL without the parameter and as a different user. Compare the bodies and the cache headers against a request with a random parameter value as a control.",
           "Ignoring a selecting parameter is a distinct sub-form because the key collision is created by an omission rather than by a path trick."),
  disproof_txt("removing the selecting parameter produces a generic response rather than the cached personalized body, so the parameter is part of the cache key",
               "the body for the parameter-less request as another user versus the personalized baseline body"),
  [(0,19),(1,3)]),
]

# ---------------- MASS_ASSIGN ----------------
# mass_assign.json: portswigger idx0 (404, 1 cand), OWASP idx1, CWE idx2
SPECS['mass_assign'] = [
 ("test", "mass_assign_isadmin_parameter_overpost",
  "A mass assignment flaw is proven when adding an unintended isAdmin parameter to a profile update request causes the created or updated object to carry administrative privilege.",
  body_txt("submit a legitimate profile update for a test account with only the intended fields and record the resulting object state as the baseline, then resend the identical request with an additional isAdmin parameter set to true. Compare the resulting object state and the privileges the account holds against the baseline.",
           "Over-posting an unintended privileged field is the defining test because the parameter names a field the form never exposed."),
  disproof_txt("the additional isAdmin parameter is ignored and the resulting object matches the baseline without administrative privilege, so binding is allowlisted",
               "the resulting object state after the over-posted request versus the baseline object state from the intended fields only"),
  [(1,8),(2,4)]),
 ("test", "mass_assign_nested_object_binding",
  "A mass assignment variant is proven when a nested object in the request body binds fields the caller is not authorized to set, such as a nested role or account object.",
  body_txt("submit a legitimate update with a flat intended payload and record the baseline object state, then resend the update with a nested object containing an unintended privileged field. Compare the nested object state and the effective privileges against the baseline and against a flat payload with the same field name at the top level.",
           "Nested binding is a distinct sub-form because developers often allowlist the top level while the binder walks the whole object graph."),
  disproof_txt("the nested privileged field is ignored or rejected and the object state matches the baseline, so nested binding is restricted",
               "the nested object state after the nested payload versus the baseline object state after the flat payload"),
  [(1,10),(2,4)]),
 ("variant", "mass_assign_constructor_binding_privileged_field",
  "A mass assignment variant uses constructor binding to set a privileged field at object creation time, so a resource created through the endpoint is born with privileges the caller should not be able to grant.",
  body_txt("create a test resource through the endpoint with only the intended fields and record the resulting object as the baseline, then create a second resource with an additional privileged field supplied in the creation request. Compare the two created objects field by field and test the privileges each one carries.",
           "Constructor binding is a distinct sub-form because the privileged value is set before any setter-level allowlist can run."),
  disproof_txt("the privileged field supplied at creation is ignored and both created objects match except for the intended fields, so creation-time binding is restricted",
               "the field-by-field comparison of the two created objects and the privileges each one carries"),
  [(1,9),(2,4)]),
 ("variant", "mass_assign_role_field_on_registration",
  "A mass assignment variant supplies a role field during account registration, so the newly created account is provisioned with a more privileged role than the registration flow allows.",
  body_txt("register a test account with the intended registration fields and record the baseline role and privileges, then register a second account with an additional role parameter set to a privileged value. Compare the role and the accessible functions of the two accounts against each other.",
           "Registration-time binding is a distinct sub-form because the object is created in the same request that should only be collecting identity data."),
  disproof_txt("the supplied role parameter is ignored and the second account carries the same default role as the baseline account, so registration binding is restricted",
               "the role and accessible functions of the account registered with the extra parameter versus the baseline account"),
  [(1,4),(2,5)]),
]

# ---------------- SSTI ----------------
SPECS['ssti'] = [
 ("test", "ssti_math_expression_evaluated_server_side",
  "A server-side template injection is proven when a mathematical expression in a parameter is evaluated by the template engine and the computed result appears in the response.",
  body_txt("send a baseline request with a plain string in the suspect parameter and record the response, then send the identical request with a template math expression such as the engine's multiplication syntax in the same parameter. Compare the response for the computed numeric result against the baseline and against a parameter value containing the same characters without template syntax.",
           "Math evaluation is the standard proof because a computed result cannot be produced by merely reflecting input."),
  disproof_txt("the expression appears verbatim in the response and no computed result is returned, so the parameter is passed as data rather than evaluated as template syntax",
               "the presence of the computed numeric result in the probe response versus the verbatim expression in the baseline response"),
  [(0,37),(1,8)]),
 ("validation", "ssti_exception_on_template_syntax_fuzz",
  "A server-side template injection is supported when fuzzing a parameter with template syntax characters raises an application exception, showing the input reaches the template engine as syntax.",
  body_txt("send a baseline request with a benign parameter value and record the response, then send the same request with a sequence of template syntax characters in the parameter. Compare the response status and error content against the baseline and against a parameter value with the same characters outside any template context.",
           "An exception on syntax fuzzing is the detection signal that distinguishes a template context from a plain string context before exploitation."),
  disproof_txt("the syntax fuzzing produces the same response as the baseline with no exception, so the parameter does not reach the template engine as syntax",
               "the response status and error content for the syntax-fuzzed parameter versus the baseline request"),
  [(0,31),(1,3)]),
 ("variant", "ssti_user_input_concatenated_into_template",
  "A server-side template injection variant concatenates user input directly into the template string before rendering, so the input becomes part of the template itself rather than data passed to it.",
  body_txt("record the baseline response for a normal request that renders the template, then submit input containing template directives in the parameter that the application builds the template from. Compare the rendered output for the effect of the directives against a request where the same input is only rendered as displayed text.",
           "Concatenation is a distinct sub-form because the flaw is in how the template is constructed, not in how the engine is configured."),
  disproof_txt("the submitted directives are rendered as literal text and have no effect on the output structure, so the input is passed as data not concatenated into the template",
               "the rendered output structure for the directive-bearing input versus the output for the same input rendered as plain text"),
  [(0,10),(1,3)]),
 ("variant", "ssti_template_engine_sandbox_escape",
  "A server-side template injection variant escapes the template engine sandbox to reach server-side objects, so a template expression can access attributes outside the sandbox's intended scope.",
  body_txt("send a baseline request for a page that renders user-influenced template content, then submit a template expression that traverses from a rendered object to an attribute outside the intended scope. Compare the response for the out-of-scope value against the baseline and against the same expression in a sandboxed control page.",
           "Sandbox escape is a distinct sub-form because the injection succeeds even where the engine's restricted mode is enabled but incomplete."),
  disproof_txt("the out-of-scope attribute is inaccessible and the expression fails or renders empty, so the sandbox restricts traversal as intended",
               "the presence of the out-of-scope value in the probe response versus its absence in the sandboxed control response"),
  [(0,11),(1,9)]),
]

# ---------------- PATH_TRAVERSAL ----------------
SPECS['path_traversal'] = [
 ("test", "path_traversal_dotdot_read_etc_passwd",
  "A path traversal flaw is proven when a parameter containing dot-dot-slash sequences reads a file outside the intended web root, such as the system password file.",
  body_txt("request an image or file through the application normally and record the baseline response, then resend the identical request with a filename parameter containing dot-dot-slash sequences pointing outside the web root. Compare the response body against the baseline and against a request with a non-existent traversal filename as a control.",
           "Reading a known system file is the defining test because the content is recognisable and cannot be produced by the intended file lookup."),
  disproof_txt("the traversal request returns the same not-found response as the non-existent filename control, so the file lookup is confined to the web root",
               "the response body for the traversal filename versus the response body for the non-existent filename control"),
  [(0,11),(1,2)]),
 ("test", "path_traversal_absolute_path_read",
  "A path traversal variant is proven when an absolute pathname in a parameter reads a file outside the intended directory, without any dot-dot sequences.",
  body_txt("record the baseline response for a normal file request, then resend the identical request with an absolute pathname in the filename parameter. Compare the response body against the baseline and against an absolute pathname of a file that does not exist as a control.",
           "Absolute path traversal is a distinct sub-form because it needs no sequence filtering bypass and works wherever the parameter is used as a filesystem path."),
  disproof_txt("the absolute pathname request is rejected or returns the not-found control response, so the parameter is not used as an unrestricted filesystem path",
               "the response body for the absolute pathname versus the response body for the non-existent absolute pathname control"),
  [(1,2),(2,1)]),
 ("validation", "path_traversal_error_message_path_disclosure",
  "A path traversal attempt is supported when error messages disclose filesystem path information, which helps an attacker craft the correct traversal strings for the target hierarchy.",
  body_txt("send a file request with a deliberately invalid filename and record the error response as the baseline, then send the same request with a traversal sequence and compare the error messages. Note whether either response discloses an absolute filesystem path and use that path to refine a follow-up traversal request.",
           "Path disclosure in errors is the supporting signal because it converts blind traversal into a directed one."),
  disproof_txt("error responses contain no filesystem path information and are identical for the invalid and traversal requests, so the errors do not assist traversal",
               "the error response text for the traversal request versus the error response text for the invalid filename baseline"),
  [(0,11),(2,5)]),
 ("variant", "path_traversal_double_encoding_bypass",
  "A path traversal variant uses double-encoded dot-dot sequences to bypass a filter that only decodes the parameter once before checking for traversal patterns.",
  body_txt("record the baseline response for a normal file request, then send the same request with a double-encoded traversal sequence in the filename parameter. Compare the response body against a single-encoded traversal request and against a double-encoded non-existent filename as a control.",
           "Double encoding is a distinct sub-form because the filter and the filesystem decode the input a different number of times."),
  disproof_txt("the double-encoded sequence is treated as a literal filename and returns the not-found control response, so decoding happens before or after filtering consistently",
               "the response body for the double-encoded traversal versus the response body for the double-encoded non-existent filename"),
  [(0,3),(1,3)]),
]

# ---------------- DESER ----------------
SPECS['deser'] = [
 ("test", "deser_untrusted_serialized_object_instantiated",
  "An insecure deserialization flaw is proven when user-controlled serialized data causes the application to instantiate an object of an unexpected class during deserialization.",
  body_txt("submit a legitimate serialized object for a test account and record the baseline response and object state, then submit a serialized object of a different class available to the application in the same parameter. Compare the response and the resulting object state against the baseline and against a malformed serialized blob as a control.",
           "Instantiating an unexpected class is the defining test because the application must deserialize before it can check what it received."),
  disproof_txt("the unexpected-class object is rejected before instantiation and the response matches the malformed-blob control, so deserialization is restricted to expected types",
               "the response and object state for the unexpected-class payload versus the malformed-blob control response"),
  [(0,19),(1,3)]),
 ("validation", "deser_checks_after_deserialization_too_late",
  "An insecure deserialization flaw is supported when a post-deserialization check fails to prevent the attack, because the malicious object already executed during the deserialization process itself.",
  body_txt("submit a serialized object that triggers observable behaviour during deserialization and record the baseline response, then submit the same object with the application's post-deserialization check disabled or bypassed by collating the check order in code review. Compare whether the deserialization-time behaviour occurred in both cases.",
           "Post-deserialization checks are the classic false defence, and the test is whether code ran before the check could stop it."),
  disproof_txt("no deserialization-time behaviour occurs for the malicious object in either configuration, so the check runs before any attacker code can execute",
               "the presence of deserialization-time behaviour for the malicious object with the check present versus with the check absent"),
  [(0,28),(1,3)]),
 ("variant", "deser_pickle_unpickling_arbitrary_code",
  "A deserialization variant uses Python pickle unpickling of untrusted data to execute arbitrary code, because unpickling can be directed to call a subprocess with attacker-chosen commands.",
  body_txt("submit a legitimate pickled object and record the baseline response, then submit a crafted pickled object that invokes a harmless marker command during unpickling. Compare the response and any marker output against the baseline and against a malformed pickle blob as a control.",
           "Pickle unpickling is a distinct sub-form because the code execution primitive is built into the format itself rather than a gadget chain."),
  disproof_txt("the crafted pickle is rejected before unpickling and no marker command executes, so untrusted pickle data is not unpickled",
               "the presence of marker command output for the crafted pickle versus its absence for the malformed-blob control"),
  [(1,15),(2,24)]),
 ("variant", "deser_gadget_chain_remote_execution",
  "A deserialization variant chains gadget objects so that deserialization itself invokes a sequence of methods ending in remote code execution, even though the application never calls the malicious method directly.",
  body_txt("submit a legitimate serialized object and record the baseline response, then submit a serialized gadget chain whose methods invoke each other during deserialization. Compare the response and any execution marker against the baseline and against a chain with the final gadget removed as a control.",
           "Gadget chaining is a distinct sub-form because the attack completes before deserialization finishes, so no application-level check can intervene."),
  disproof_txt("the gadget chain is rejected before any chained method executes and the response matches the truncated-chain control, so deserialization cannot drive method invocation",
               "the execution marker for the full gadget chain versus the execution marker for the truncated-chain control"),
  [(0,23),(1,7)]),
 ("variant", "deser_transient_field_sensitive_data_exposure",
  "A deserialization variant exposes sensitive fields that were supposed to stay private, because serialized data retains all object attributes including fields the developer intended to be transient.",
  body_txt("serialize an object containing a sensitive field and record the serialized form, then deserialize it in a fresh request and compare the restored object state against the original. Check whether the sensitive field survived the round trip or was nulled as a transient field should be.",
           "Transient-field handling is a distinct sub-form because the flaw is data exposure rather than code execution, but it shares the deserialization root cause."),
  disproof_txt("the sensitive field is nulled after the round trip, so transient marking works and the field is not retained in serialized data",
               "the restored object state for the sensitive field after the round trip versus the original object state before serialization"),
  [(1,21),(2,15)]),
]

# ---------------- CSRF ----------------
SPECS['csrf'] = [
 ("test", "csrf_state_change_without_token_cross_site",
  "A CSRF flaw is proven when a state-changing request succeeds with no CSRF token when delivered cross-site, because the server relies only on the automatically included session cookie.",
  body_txt("perform a state-changing action legitimately and record the resulting state as the baseline, then deliver the identical request cross-site with no CSRF token and compare the resulting state against the baseline and against a request with an invalid token.",
           "No-token cross-site success is the defining test because it separates token protection from mere cookie authentication."),
  disproof_txt("the no-token cross-site request is rejected and the state is unchanged, while the legitimate request with a valid token succeeds, so the token is enforced",
               "the resulting state after the no-token cross-site request versus the resulting state after the valid-token baseline request"),
  [(0,23),(1,12)]),
 ("test", "csrf_samesite_absence_cookie_included_cross_site",
  "A CSRF flaw is supported when session cookies are included in cross-site requests because no SameSite restriction is set, allowing the browser to attach credentials to a forged request.",
  body_txt("record the Set-Cookie attributes of the session cookie as the baseline, then deliver a state-changing request from a cross-site origin and record whether the cookie was attached and the action performed. Compare the result with a request carrying a restrictive SameSite attribute in a control deployment.",
           "Cookie inclusion cross-site is the enabling condition, and the attribute inspection makes it directly measurable rather than inferred."),
  disproof_txt("the session cookie is not attached to the cross-site request and the action is not performed, so SameSite or equivalent restrictions prevent the forgery",
               "whether the session cookie was attached to the cross-site request and the resulting state change versus the same-site baseline"),
  [(0,24),(1,13)]),
 ("validation", "csrf_referer_only_validation_bypass",
  "A CSRF defense that relies only on Referer header validation is bypassable, because the Referer header can be suppressed or forged and the server then accepts the forged request.",
  body_txt("perform a state-changing action with a legitimate Referer header and record the baseline success, then resend the identical request with the Referer header removed and again with a forged cross-site Referer value. Compare the resulting state against the baseline and against a request with a valid CSRF token.",
           "Referer-only validation is the classic weak defence, and the test is whether omitting the header fails closed or open."),
  disproof_txt("requests with a missing or forged Referer header are rejected and the state is unchanged, so the validation fails closed",
               "the resulting state after the missing-Referer request versus the resulting state after the legitimate-Referer baseline request"),
  [(0,27),(1,29)]),
]

# ---------------- MISCONFIG manual ----------------
MANUAL = [
 ("test", "misconfig_default_accounts_enabled_unchanged",
  "A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.",
  "Default accounts and their passwords are still enabled and unchanged.",
  (1,6),
  body_txt("attempt to authenticate with the vendor default credentials for the product and record the result, then compare it with an authentication attempt using a random password of the same length. Record the response status and the resulting session privileges for both attempts.",
           "Default credentials are the most direct misconfiguration test because success requires no exploit at all, only the published default."),
  disproof_txt("the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed",
               "the authentication result for the default credentials versus the authentication result for a random password of the same length"),
  "https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html"),
 ("validation", "misconfig_verbose_error_stack_trace_disclosure",
  "A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.",
  "Error handling reveals stack traces or other overly informative error messages to users.",
  (1,7),
  body_txt("trigger an application error with an invalid parameter and record the error response as the baseline, then trigger the same class of error through a different endpoint and compare the verbosity of the two responses. Note whether class names, file paths, or stack frames appear in either response.",
           "Verbose errors are a measurable misconfiguration because the information disclosed can be read directly from the response."),
  disproof_txt("error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose",
               "the error response text for the triggered error versus a generic failure response from a hardened endpoint"),
  "https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html"),
 ("variant", "misconfig_secure_by_default_config_drift",
  "A security misconfiguration variant is proven when a system that was secure by default drifts to an insecure configuration after manual setup, because the default was not enforced by the configuration process.",
  None,
  (2,2),
  body_txt("deploy the system with its default configuration and record the security-relevant settings as the baseline, then apply the documented manual setup steps and compare the resulting settings against the baseline. Flag any setting that became less restrictive during setup.",
           "Configuration drift after setup is a distinct sub-form because the insecure state is produced by following the installation process rather than by an attacker."),
  disproof_txt("the manual setup steps leave every security-relevant setting at least as restrictive as the default, so setup does not undo the secure default",
               "the security-relevant settings after manual setup versus the settings in the default deployment baseline"),
  None),
]

def build():
    summary = {}
    for cid, specs in SPECS.items():
        if specs == 'MANUAL':
            items = []
            for (kind, slug, claim, q1, acand, body, disproof, u1) in MANUAL:
                if q1 is None:
                    ua, qa = q('misconfig', 1, 6)  # CWE-16 topical sentence
                    ub, qb = q('misconfig', acand[0], acand[1])
                    sources = [
                        {"url": ua, "quote": qa, "source_type": "docs"},
                        {"url": ub, "quote": qb, "source_type": "cheatsheet"},
                    ]
                else:
                    ub, qb = q('misconfig', acand[0], acand[1])
                    sources = [
                        {"url": u1, "quote": q1, "source_type": "docs"},
                        {"url": ub, "quote": qb, "source_type": "cheatsheet"},
                    ]
                items.append({
                    "item_key": f"{cid}.w283.{kind}.{slug}",
                    "kind": kind, "claim": claim, "body": body, "disproof": disproof,
                    "sources": sources,
                })
            with open(f'{OUT}/{cid}.json','w',encoding='utf-8') as f:
                json.dump({"items": items}, f, indent=1, ensure_ascii=False)
            summary[cid] = len(items)
            continue
        items = []
        for (kind, slug, claim, body, disproof, pair) in specs:
            (si1, ii1), (si2, ii2) = pair
            u1, qt1 = q(cid, si1, ii1)
            u2, qt2 = q(cid, si2, ii2)
            items.append({
                "item_key": f"{cid}.w283.{kind}.{slug}",
                "kind": kind, "claim": claim, "body": body, "disproof": disproof,
                "sources": [
                    {"url": u1, "quote": qt1, "source_type": "docs"},
                    {"url": u2, "quote": qt2, "source_type": "docs"},
                ],
            })
        with open(f'{OUT}/{cid}.json','w',encoding='utf-8') as f:
            json.dump({"items": items}, f, indent=1, ensure_ascii=False)
        summary[cid] = len(items)
    print(json.dumps(summary, indent=1))
    print("total", sum(summary.values()))

if __name__ == '__main__':
    build()
