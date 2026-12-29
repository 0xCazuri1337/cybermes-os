# Methodology — API-to-API Trust Failures

> Derived from 26 verified items. Regenerate with `python -m wks.methodgen --class api_trust --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A backend assumes its caller is trusted because the caller is internal, and the boundary is never enforced.

**References.** CWE-918 · API8:2023

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**A machine-to-machine client credential that reaches an API path intended only for logged-in users is the prerequisite for api_trust findings, and it must be shown by obtaining the M2M token and replaying it rather than inferred from the endpoint existing.**

Enumerate the token endpoints the tenant exposes, obtain a client-credentials token for the service principal, and record the audience and scope in the response. Then call the user-facing endpoint with only that token. Okta is explicit that a machine-to-machine sign-in flow is silent and requires no user interaction while still needing the same levels of authentication and authorization, which is the asymmetry to test: the caller is a program with no user behind it and the question is whether the API can tell the difference. Record the status code and whether a response the reference implementation reserves for authenticated users comes back.

- *Disproof:* The prerequisite is absent if the M2M token is rejected at the token endpoint for the target audience, if the API returns 401 or 403 for the service token where it returns 200 for a user token, or if the endpoint was always intended to be machine-accessible and carries no user-scoped data. In each case there is no trust boundary crossed.
- *Evidence:* high_confidence — [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/); [tailscale.com](https://tailscale.com/docs/features/workload-identity-federation)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**An API whose per-application access policy is permissive rather than grant-based will mint a token for any registered client, so the observable signal is not a failed request but a successful token issuance from a client the target never approved.**

For each API in the tenant, read its application access policy for user access and for client access separately. Where the policy is permissive for user access, drive an authorization request from a client you control that has no grant for that API and observe a successful token response rather than an immediate denial. Auth0's evaluation order is the reference: a grant-required policy checks for a matching grant and denies when none exists, while the permissive user-access policy skips the grant check and returns the requested scopes. Record the client_id, the audience and the granted scopes from the response, because that triple is the finding.

- *Disproof:* The signal is false if the unapproved client's token request is denied, or if the granted scopes are empty or narrower than the API actually requires, in which case the permissive policy granted nothing exploitable. It is also false where the client is a first-party app in a tenant where the API is documented as open to any authenticated application.
- *Evidence:* high_confidence — [auth0.com](https://auth0.com/blog/developers-guide-api-access-policies-auth0/); [tailscale.com](https://tailscale.com/docs/reference/trust-credentials)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**An access token minted for one audience that is accepted by a sibling API proves the resource server is not validating the audience claim, and the test is a straight cross-audience replay of one legitimate token against a second endpoint.**

Obtain two tokens from the same tenant, one per audience, and confirm each works against its own API. Then replay token A against API B with nothing changed. A 200 means API B never compared the audience against its own identifier, so any token the tenant ever issues to any client is a valid credential there. Tailscale's federation description of validating standard claims including audience is the reference behaviour, and its note that RS256 permits a token valid for multiple audiences is why one token can otherwise be legitimate everywhere. Record the exact audience of the token and the identifier the second API expects.

- *Disproof:* The finding is disproved if API B rejects the foreign-audience token with 401 or 403, if B's expected audience is deliberately the same shared value as A's, or if the 200 was served from a cache rather than an authorization decision. Also disprove it when the token carries a scope B independently enforces, which narrows the impact but does not make the audience check present.
- *Evidence:* high_confidence — [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/); [tailscale.com](https://tailscale.com/docs/features/workload-identity-federation)

**First, test the \whoami endpoint, which requires authorization: Select + in the Postman workbench to open a new request tab.**

r Password . Select the Headers tab and add two new headers: Name : Cache-Control and Value : no-cache Name : Content-Type and Value : application/x-www-form-urlencoded Click Send to receive an access token. Copy the value returned in the access_token object field and use it for testing your API in the next section. Query the hello and whoami endpoints Now you can test your secured API endpoints. First, test the \whoami endpoint, which requires authorization: Select + in the Postman workbench to open a new request tab. Enter https://localhost:44336/api/whoami for URL . Select the Authorization tab, and then select the Bearer Token for type . Enter the token that you received earlier for Token . Click Send . Ensure that you received a 200 OK response. Select the Authorization tab, and then select No Auth for type . Ensure that you received a 401 Unauthorized response. Now test the hello endpoint that doesn't req

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“First, test the \whoami endpoint, which requires authorization: Select + in the ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [auth0.com](https://auth0.com/docs/secure/tokens/token-best-practices); [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/)

**Overview Background services and third-party APIs that access your APIs require the same levels of authentication and authorization (opens new window) as users who access your web apps.**

Core 3.x API Quickstart Sample Code (opens new window) Note : Several standalone tools can send requests to APIs and allow you to inspect the responses. Our documentation uses Postman and offers Postman Collections (opens new window) to test its APIs more efficiently with a GUI. It also includes HTTP requests as text for those who prefer to use a terminal utility such as cURL (opens new window) . Overview Background services and third-party APIs that access your APIs require the same levels of authentication and authorization (opens new window) as users who access your web apps. However, a machine-to-machine sign-in flow is silent and requires no user interaction. Use Okta to grant the correct level of access to your APIs on your behalf. This quickstart contains the following tasks: Check that API Access Management is enabled Create and configure a new web API to use Okta Configure different levels of access for different endpoints Enable CORS for your API Test your API

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Overview Background services and third-party APIs that access your APIs require ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/); [tailscale.com](https://tailscale.com/docs/features/workload-identity-federation)

**Now test the hello endpoint that doesn't require authorization: Select + in the Postman workbench to open a new request tab.**

Postman workbench to open a new request tab. Enter https://localhost:44336/api/whoami for URL . Select the Authorization tab, and then select the Bearer Token for type . Enter the token that you received earlier for Token . Click Send . Ensure that you received a 200 OK response. Select the Authorization tab, and then select No Auth for type . Ensure that you received a 401 Unauthorized response. Now test the hello endpoint that doesn't require authorization: Select + in the Postman workbench to open a new request tab. Enter https://localhost:44336/api/hello for URL . Select the Authorization tab, and then select the Bearer Token for type . Enter the token that you received earlier for Token . Click Send . Ensure that you received a 200 OK response. Select the Authorization tab, and then select No Auth for type . Ensure that you still receive a 200 OK response. Next steps Learn more about the concepts introduce

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Now test the hello endpoint that doesn't require authorization: Select + in the ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/); [tailscale.com](https://tailscale.com/docs/features/workload-identity-federation)

**Federated workload token returns user-scoped data (name/email/orders).**

2026 web-improve research (A2A/OpenCode cross-checked). Title: Workload-identity federation without user context (2024-2025)

- *Disproof:* User endpoints reject tokens lacking user principal or federated audience/actor scope; return service-scoped only.
- *Evidence:* high_confidence — [developers.openai.com](https://developers.openai.com/api/reference/python); [tailscale.com](https://tailscale.com/docs/features/workload-identity-federation); [www.encryptionconsulting.com](https://www.encryptionconsulting.com/apis-the-new-attack-surface/)

**When enabled, API AM allows you to create an authorization server that establishes a security boundary for your APIs.**

eplace it with your Okta domain. Note : For a similar use case where Okta secures a machine-to-machine sign-in flow between a background service app and the Okta APIs, rather than a service app and your own API, see Implement OAuth for Okta with a service app Check that API Access Management is enabled API Access Management (API AM) is the feature in your org that allows Okta to secure your APIs. When enabled, API AM allows you to create an authorization server that establishes a security boundary for your APIs. All new developer orgs have API AM enabled by default, but it’s optional for production orgs. Check that it’s enabled in your org as follows: Open the Admin Console for your org.
 Sign in to your Okta organization (opens new window) with your administrator account. Click Admin in the upper-right corner of the page. Go to Security > API to view the API AM area. If no Authorization Servers tab exis

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When enabled, API AM allows you to create an authorization server that establish”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/); [tailscale.com](https://tailscale.com/docs/features/workload-identity-federation)

**Upstream API accepts Agent-proxied user token whose audience names another service.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: AI-agent / MCP confused deputy with token passthrough (2025-2026)

- *Disproof:* Upstream rejects token with mismatched `aud/resource`; agent obtains separate scoped token per target.
- *Evidence:* high_confidence — [corsair.dev](https://corsair.dev/blog/connect-ai-agents-internal-apis-private-systems); [frontegg-7f203039.mintlify.app](https://frontegg-7f203039.mintlify.app/frontmcp/v/1.4/plugins/skilled-openapi/security); [mnemoverse.com](https://mnemoverse.com/docs/library/how-ai-agents-trust-each-other)

**Client fetch of server URL returns metadata/internal body to server or logs.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: MCP server → client SSRF to cloud metadata (2025)

- *Disproof:* Egress allowlist + private-IP/metadata deny ranges block before fetch; DNS-rebinding defense present.
- *Evidence:* high_confidence — [corsair.dev](https://corsair.dev/blog/connect-ai-agents-internal-apis-private-systems); [frontegg-7f203039.mintlify.app](https://frontegg-7f203039.mintlify.app/frontmcp/v/1.4/plugins/skilled-openapi/security); [www.encryptionconsulting.com](https://www.encryptionconsulting.com/apis-the-new-attack-surface/)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**An API trust boundary failure is proven when a machine-to-machine client credentials token reaches a user-scoped API path and returns user data, rather than being rejected as non-user.**

Service-to-service authentication is silent by design, so the test is whether the user-facing API can tell a program caller from a user caller. Test procedure: enumerate the token endpoint, obtain a client-credentials token for a service principal, and record its audience and scope. Then call a user-facing endpoint with only that token and compare the response against the same call with a user token and with no token. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when the service token is rejected at the user-facing endpoint with 401 or 403 where the user token succeeds, so the trust boundary is enforced The distinguishing check is the response from the user-facing endpoint to the service token versus the response to a user token for the same resource If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html); [portswigger.net](https://portswigger.net/web-security/api-testing)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**Reject a api_trust finding until it is distinguished from the adjacent behaviour this class also covers. "An API whose per-application access policy is permissive rather than grant-based will mint a token for any registered client, so the observable signal is not a failed request but a successful token issuance from a client the target never..." and "An access token minted for one audience that is accepted by a sibling API proves the resource server is not validating the audience claim, and the test is a straight cross-audience replay of one legitimate token against a second endpoint." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: An API whose per-application access policy is permissive rather than grant-based will mint a token for any registered client, so the observable signal is not a failed request but a successful token issuance from a client the target never...

Adjacent behaviour that produces the same observable result: An access token minted for one audience that is accepted by a sibling API proves the resource server is not validating the audience claim, and the test is a straight cross-audience replay of one legitimate token against a second endpoint.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An access token minted for one audience that is accepted by a sibling " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [auth0.com](https://auth0.com/blog/developers-guide-api-access-policies-auth0/); [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/)

**Reject a api_trust finding until it is distinguished from the adjacent behaviour this class also covers. "A machine-to-machine client credential that reaches an API path intended only for logged-in users is the prerequisite for api_trust findings, and it must be shown by obtaining the M2M token and replaying it rather than inferred from the..." and "An API whose per-application access policy is permissive rather than grant-based will mint a token for any registered client, so the observable signal is not a failed request but a successful token issuance from a client the target never..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A machine-to-machine client credential that reaches an API path intended only for logged-in users is the prerequisite for api_trust findings, and it must be shown by obtaining the M2M token and replaying it rather than inferred from the...

Adjacent behaviour that produces the same observable result: An API whose per-application access policy is permissive rather than grant-based will mint a token for any registered client, so the observable signal is not a failed request but a successful token issuance from a client the target never...

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An API whose per-application access policy is permissive rather than g" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [auth0.com](https://auth0.com/blog/developers-guide-api-access-policies-auth0/); [developer.okta.com](https://developer.okta.com/docs/guides/protect-your-api/main/)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 6. Impact

_What is actually demonstrable, and what to stop claiming._

**A service credential keeps minting access tokens after the human or role that created it loses access, so removing a person's privileges does not remove the API access those privileges were used to grant.**

Have a user with a specific role create a scoped service credential through the documented API or console flow, confirm it works, then revoke that user's access or demote them entirely and wait out any token cache. Request a fresh access token with the stored credential alone. A successful token issuance proves the credential is not bound to the creator's current privileges. Okta documents exactly this, noting that an OAuth client created by a user continues to function and generate access tokens even if the user no longer has access to the tailnet, which is the behaviour to record together with the scope set the credential carries.

- *Disproof:* The impact does not hold if token issuance fails after the creator's access is revoked, if the credential is automatically deleted with the account, or if the scopes it carries were already narrower than the revoking role's permissions so no privilege was actually retained. Record the revoked role and the granted scopes to decide which.
- *Evidence:* high_confidence — [okta.com](https://www.okta.com/blog/identity-security/beyond-sso-mfa-continuous-identity/); [tailscale.com](https://tailscale.com/docs/reference/trust-credentials)

## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Chaining.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
