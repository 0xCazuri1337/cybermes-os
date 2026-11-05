<!-- GENERATED from db/wks.db — do not edit -->
# Rate limiting and throttling

## Definition

Missing or ineffective throttling on a security-relevant operation, including the cases where the operation is not reachable at all.

- **CWE:** None
- **OWASP:** None
- **Surface:** identity

Canonical home for `rate_limit`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **identity**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A failure counter keyed on the source IP address instead of on the account is bypassable by a spray: an attacker rotating source addresses never trips any one counter, which is why the counter must be associated with the account.**

The mechanism being hunted is a counter whose key does not match the attacker's cost model. The OWASP Authentication Cheat Sheet fixes the counter to the account rather than the source IP address, and RFC 6585 makes the same point normatively by declining to define how the origin server identifies the user: counting per-resource, across the whole server, or among a set of servers are all legal, and the client may be identified by credentials or by a stateful cookie. On the target, the observable is a login or OTP endpoint whose throttling state lives somewhere the tester can vary at will - a proxy header, a cookie, a session id - so the request budget is reset by changing that value rather than by slowing down. Confirm by driving N+1 failures from a fixed identity and then repeating from a fresh identity: if the second identity is accepted immediately, the counter is keyed on something the client controls.

*Disproof:* Refuted if sending the same number of failures from two distinct source addresses leaves the second identity throttled, or if the server rejects any request carrying a rotated/forged identity header rather than counting it against a fresh budget.

**A limit that is set too generously does not fail closed: once the configured request limit is reached the server begins offloading or queueing new requests, and at peak rates the queue itself overflows and requests are discarded, so the value of the limit is the availability control.**

The negative signal is not an unbounded counter but a counter set higher than the backend can absorb. API4:2023 states that an API is vulnerable if at least one of the listed limits is missing or set inappropriately (e.g. too low/high), and enumerates them: execution timeouts, maximum allocable memory, maximum number of file descriptors, maximum number of processes, maximum upload file size, number of operations per single client request, records per page, and third-party spending limits. Wikipedia describes the consequence of a limit being reached at the protocol layer: the server offloads new requests and does not respond to them, sometimes queueing them, and at peak times the request rate exceeds even the queue capacity so requests have to be thrown away. The hunting move is to raise one limit on the target and then apply a burst that a sane value would have shed.

*Disproof:* Refuted if a burst far above the documented ceiling is shed at the edge (429 or 503) with no measurable latency growth, no queueing backlog and no growth in server-side memory, CPU or backend call volume.

**A high volume of failed logon attempts followed by a single success from the same user, host or timeframe is the log signature that separates throttled spraying from a user's own typo, and it is only visible if authentication failures are logged at all.**

The indicator is temporal, not volumetric. ATT&CK's brute-force detection analytics describe high volume of failed logon attempts followed by a successful one from a suspicious user, host, or timeframe, multiple authentication failures for valid or invalid users followed by success from the same IP or user, and password spraying or brute force attempts across a user pool within short time intervals. The Authentication Cheat Sheet makes logging the precondition for seeing any of it, directing that logging and monitoring of authentication functions be enabled to detect attacks and failures. A missing limiter and a missing log produce the same quiet endpoint from the outside, so on the target the check is whether a deliberate low-and-slow failure burst leaves any retrievable trace at all - if the burst is invisible in the application's own logs, the absence of a lockout is not the only finding.

*Disproof:* Refuted if a controlled burst of failed logins followed by one correct login is retrievable from the target's authentication logs with the user, source and timestamp fields needed to correlate the failures to the success.

## Exploitation

**A fixed-window counter zeroes its tally at the boundary, so a client that spends its full allowance in the last seconds of one window and the first seconds of the next gets nearly twice the documented per-period allowance.**

A fixed-window limiter divides time into discrete blocks and zeroes the counter when the next block starts, so the limit is per-window rather than per-interval. A differential burst straddling the boundary — full allowance in the last instants of window W and full allowance in the first instants of window W+1 — returns roughly 2N successes while no single window ever exceeds N. The disproof is a remaining-quota or reset indicator that jumps back to full at the boundary rather than decaying continuously across it, or an implementation that survives as a token bucket or sliding-window log.

*Disproof:* Refuted if the straddling burst is refused at exactly the count a mid-window burst of the same size is refused, or the remaining-quota header never returns to full at any boundary and instead decays continuously, or the limiter's state survives the boundary as a token bucket or sliding-window log.

**A per-replica counter enforces the full allowance independently on every backend, so the real ceiling is the documented limit multiplied by the replica count while every individual replica's counter still reads as correct.**

Where the counter lives decides how many ceilings exist. A gateway or application keeping its counter in local memory or a per-node store counts each request against whichever replica received it, and the replicas share nothing; a round-robin load balancer hands each replica a full allowance, so the product documentation's number is a per-replica number. Test by differential burst: establish the documented limit N for a sticky path, then send the same client's requests through the normal balanced path and total the successes across every replica. Per-replica counting is confirmed when the aggregate passes N at roughly one N per replica while each per-backend counter stays within N. Two amplifiers of the same defect sit in the same pass: the limiter silently reverts to local counting when the shared store is unreachable, and per-endpoint limits grant every endpoint its own allowance, multiplying again across endpoints on the same replica.

*Disproof:* Refuted if the same client is refused after N successes in total once its requests are spread across all replicas, or if the counter is read and written in a shared store every replica consults so the enforced total is fleet-wide, or if a consistent-hashing load balancer already pins the client to one replica and the measured aggregate then equals N, or if adding replicas leaves the measured aggregate cut-off unchanged. Failing to observe the multiplier is not refutation when the limiter silently fell back to local counters, which must be ruled out by confirming the shared store is reachable.

**An account lockout that disables the account after a low failure threshold converts password guessing into a denial of service reachable by anyone who knows the username.**

The lockout primitive is reachable by anyone who knows the username: a burst of wrong passwords locks out the victim account, turning the protection into an availability attack. The OWASP Authentication Cheat Sheet names this failure mode explicitly — care must be taken to prevent the lockout being used to cause a denial of service by locking out other users' accounts — and names the recovery path an attacker relies on, allowing the forgotten password function to log in even if the account is locked out. On the target the observation is an unauthenticated endpoint where a handful of wrong passwords produces a response naming the victim account and a duration, after which the legitimate owner is locked out of their own account.

*Disproof:* Refuted if the lockout is applied per source address rather than per account, or if the response never confirms that a named account has been locked, or if a working recovery path remains available to the account owner for the whole lockout period.

**Throttling a single expensive operation per client is a distinct control from limiting overall request frequency, so OTP and password-recovery endpoints stay abusable when only a global per-timeframe limit is present.**

API4:2023 separates the two controls: a limit on how often a client can interact with the API within a defined timeframe, and a separate requirement to limit or throttle how many times a single client can execute a single operation, with validate an OTP and request password recovery without visiting the one-time URL as the examples. CWE-770 states the coarse form of the same control, tracking the rate of requests received from users and blocking requests that exceed a defined rate threshold. The test is per-operation: hold total request volume under the global limit and hammer one operation; an OTP endpoint that stays abusable at a rate well inside the documented global request limit is missing its per-operation counter.

*Disproof:* Refuted if repeatedly triggering one operation at a rate well inside the documented global request limit is still rejected or delayed by a per-operation counter, or if the operation is inherently single-use and the second use is rejected on state rather than on a counter.

**A limiter whose counter is held per replica enforces the full configured allowance independently on every backend, so one client that spreads its requests across N replicas spends that allowance N times and the real ceiling is the documented limit multiplied by the replica count while every individual replica's counter still reads as correct.**

Where the counter lives decides how many ceilings exist. A gateway or application that keeps its counter in local memory or a per-node store counts each request against whichever replica happened to receive it, and the replicas share nothing; a load balancer that distributes one client's requests round-robin therefore hands each replica a full allowance, and the product documentation's number is a per-replica number. Test it by differential burst against the replica set. Establish the documented limit N for one client, then send requests pinned to a single backend (sticky cookie, direct origin address, or consistent hashing on a client identifier) and confirm N is the cut-off there; then send the same client's requests through the normal balanced path and total the successes across every replica. Per-replica counting is confirmed when the aggregate passes N at roughly one N per replica while the per-backend counters each stayed within N. Two amplifiers of the same defect belong in the same pass: a limiter configured against a shared counter store silently reverts to local counting when that store is unreachable, so the multiplier appears only during the outage, and a per-route or per-endpoint limit grants every endpoint its own allowance, which multiplies again across endpoints on the same replica. Compare the response headers for a remaining-calls value that resets to full on each backend independently rather than decreasing across the fleet.

*Disproof:* Refuted if the same client is refused after N successes in total once its requests are spread across all replicas, or if the counter is read and written in a shared store that every replica consults so the enforced total is fleet-wide, or if a consistent-hashing load balancer already pins the client to one replica and the measured aggregate then equals N, or if adding replicas leaves the measured aggregate cut-off unchanged. Failing to observe the multiplier is not refutation when the limiter silently fell back to local counters, which must be ruled out separately by confirming the shared store is reachable.

**A server that allocates a reusable resource per actor with no intended restriction on the size or number of allocations is unbounded resource consumption, and it is exploitable with plain repeated requests rather than with any credential guess at all.**

This sub-mechanism has nothing to do with password guessing. CWE-770 defines the weakness as a product that allocates a reusable resource or group of resources on behalf of an actor without imposing any intended restrictions on the size or number of resources that can be allocated, and API4:2023 names the same gap in the API form: it is common to find APIs that do not limit client interactions or resource consumption, and a crafted request carrying a parameter that controls the number of resources returned identifies it, with the same being valid for batched operations. On the target the probe needs no credentials: send an ordinary authenticated or anonymous request that names a large page size, a deep batch, or a large body, and watch the server's memory, CPU and response time rather than its status code.

*Disproof:* Refuted if the response to an oversized page-size, batch-depth or payload request is a bounded error (413, a capped record count, or a documented maximum) and repeating the same request produces no growth in server-side resource use.

**Resource consumption is bounded by constraining allocation per unprivileged user and by rejecting oversized payloads at the protocol edge, so the per-user cap and the maximum-size refusal are two halves of the same control rather than two independent ones.**

Resource consumption is bounded by constraining allocation per unprivileged user and by rejecting oversized payloads at the protocol edge, so the per-user cap and the maximum-size refusal are two halves of the same control rather than two independent ones. CWE-770's architecture-and-design mitigation is to limit the amount of resources that are accessible to unprivileged users, to set per-user limits for resources, and to allow the system administrator to define those limits. The protocol-level half of the same bound is described in HTTP/1.1: 413 Payload Too Large is the server refusing to process a request because the payload is larger than it is willing or able to process, and where the condition is temporary the server should generate a Retry-After header field indicating after what time the client may try again. API4:2023 supplies the concrete parameter list for the same idea - maximum length for strings, maximum number of elements in arrays, and maximum upload file size regardless of whether it is stored locally or in cloud storage. The test is whether the bound is per-user and whether it is enforced before the allocation happens.

*Disproof:* Refuted if every oversized request is refused with 413 before any allocation, and if a single unprivileged account cannot raise its own ceiling by re-authenticating, changing address, or issuing a second session.

**The correct server-side signal for a client that exceeded its budget is a 429 response whose representation explains the condition and may carry Retry-After, so a handler that answers with 200, or omits the explanation, gives a client no way to back off.**

RFC 6585 defines 429 Too Many Requests as the status for a client that has sent too many requests in a given amount of time, and requires the response representation to include details explaining the condition while making Retry-After optional but meaningful. HTTP/1.1 defines the neighbouring case: 503 Service Unavailable means the server is currently unable to handle the request due to a temporary overload or scheduled maintenance which will likely be alleviated after some delay, and the server may send a Retry-After header field to suggest how long the client should wait. On the target, the check is a repeated-burst probe reading the status line and headers, not the body: a limiter that keeps returning 200 with a truncated or error-shaped payload is enforcing nothing the client can act on, and a 429 that carries no Retry-After still leaves the client to guess the delay and retry immediately.

*Disproof:* Refuted if the burst produces 429 with an explanatory body and a Retry-After value, or if the server instead answers 503 with Retry-After, which HTTP/1.1 defines for the same temporary-overload condition.

**Throttling a single expensive operation per client is a distinct control from limiting overall request frequency, so an endpoint that validates an OTP or issues a password-recovery token stays abusable even when a global per-timeframe limit is present and correctly tuned.**

Two different counters are being conflated. API4:2023 separates them in its prevention guidance: it asks for a limit on how often a client can interact with the API within a defined timeframe, notes that rate limiting should be fine tuned based on the business needs because some endpoints require stricter policies, and then asks separately to limit or throttle how many times a single client or user can execute a single operation, giving validate an OTP and request password recovery without visiting the one-time URL as the examples. CWE-770 states the coarse form of the same control, tracking the rate of requests received from users and blocking requests that exceed a defined rate threshold, and the Authentication Cheat Sheet gives the credential-side shape: a mechanism that prevents too many attempts at guessing a password, whose controls include a maximum number of attempts, with the lockout duration in some implementations doubling after each failure. The test is per-operation: hold total request volume under the global limit and hammer one operation.

*Disproof:* Refuted if repeatedly triggering one operation at a rate well inside the documented global request limit is still rejected or delayed by a per-operation counter, or if the operation is inherently single-use and the second use is rejected on state rather than on a counter.

**An account lockout that disables the account for a long or permanent period after the failure threshold converts password guessing into a denial of service, because the lockout primitive is reachable by anyone who knows the username.**

This is the availability face of throttling. The defensive control and the attack share one trigger: a burst of failed logins. The Authentication Cheat Sheet names the failure mode explicitly - care must be taken to prevent the lockout being used to cause a denial of service by locking out other users' accounts - and names the recovery path an attacker relies on, allowing the forgotten password functionality to log in even if the account is locked out. CWE-770 states the same consequence in the abstract: allocating resources without limits lets an attacker prevent other systems, applications or processes from accessing the same type of resource, and it is easy to consume many resources by rapidly making many requests. On the target, the observation is an unauthenticated endpoint where a handful of wrong passwords produces a response naming the victim account and a duration, and where the legitimate owner is then locked out of their own account.

*Disproof:* Refuted if the lockout is applied per source address rather than per account, or if the response never confirms that a named account has been locked, or if a working recovery path remains available to the account owner for the whole lockout period.

**** A limiter that keys on `X-Forwarded-For` (or `X-Real-IP`, `Forwarded`, `X-Originating-IP`) without confirming the request arrived from a configured trusted proxy lets the attacker present a fresh address per request and reset the bucket every time.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: L1 — `X-Forwarded-For` / `Forwarded` / `X-Real-IP` trust without trusted-proxy validation

*Disproof:* ** If rotating `X-Forwarded-For` / `Forwarded` / `X-Real-IP` values never resets the counter (same throttle at the same total request count regardless of header) and spoofed headers from an untrusted source are ignored, there is no header-trust bypass.

**** A path-scoped limiter keyed on the raw request path and a router that normalises afterwards (case-folding, `//` collapse, `/.`/`/..`, trailing slash) hands out a fresh bucket per raw variant while routing every variant to the same sensitive handler.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: L2 — URI-normalisation bypass (case, trailing slash, double slash, dot-segments against path-scoped limiters)

*Disproof:* ** If `/api/login`, `/api/Login`, `/api/login/`, `//api/login`, `/api/./login` all draw from the same bucket (aggregate count throttles at the documented ceiling), there is no normalisation bypass.

**** A limiter that keys on `user_id` (or IP) taken from the first occurrence of a parameter while the application logic consumes the last occurrence (or vice versa) lets `?user=victim&user=attacker` straddle two buckets and halve the effective guardrail on sensitive operations.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: L3 — Parameter-pollution / cache-key confusion to split the rate-limit key

*Disproof:* ** If parameter-polluted requests (`?user=a&user=b` in either order) are consistently keyed to the same identity the app acts on and allowlisted total requests across the polluted group still throttles at the normal ceiling, there is no pollution key-split.

## Variations

**Rate limiting keyed on source IP is bypassable by proxy rotation or spoofed, client-controlled headers so the attacker never trips a single counter.**

A limiter whose counter is key on the source IP address fails the OWASP 'fail closed' test: the Authentication Cheat Sheet fixes the counter on the account, not the origin address, so an attacker rotating source addresses never trips any one counter. Observed vectors are headers the backend trusts — X-Forwarded-For, X-Real-IP, X-Client-IP, X-Originating-IP, True-Client-IP, CF-Connecting-IP and X-Remote-IP — each supplied with a fresh value per request, so every request appears to come from a new address. A per-IP counter is the pattern that fails the spray test: the second identity sent without throttling is accepted immediately because the budget was reset by changing the header the client controls rather than by slowing down.

*Disproof:* The bypass fails when the limiter keys on account or session rather than IP alone, validates or ignores forwarded headers, or combines the header with a session-bound counter so the header is only one factor in the key.

**Batching or parameter pollution compresses many logical operations into one physical request, bypassing per-request and per-operation rate limits.**

A single HTTP request carrying N logical operations defeats per-request throttling entirely: GraphQL alias-based batching (N queries in one POST), JSON array endpoints that accept a batch of items instead of one, and HTTP parameter pollution where a rate limiter keys on the first occurrence of a parameter while the backend iterates the duplicate keys. OWASP API4:2023 separates a global request throttle from a per-operation throttle, and batching defeats both by issuing N logical requests in 1 physical request. The 0xHavBay writeup documents alias-based GraphQL batching (100+ operations in one request) and the API Gateway vs Backend precedence variant, where the gateway picks the first id and the backend picks the last.

*Disproof:* The bypass fails when each logical operation carries its own per-operation counter, when the batch endpoint is itself subject to the same global throttle, or when the server detects and rejects oversized batches before applying the per-operation limit.

**A rate limit configured to throttle over-maximum requests while allowing requests at a lower rate creates a variant where a brief spike is tolerated but a sustained burst is mitigated, because the decision follows the current observed rate.**

Test procedure: record the response for a brief spike as the baseline, then sustain a burst past the maximum and compare which requests pass and which are throttled against a slow control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A brief spike that is fully blocked the same as a sustained burst shows the rule blocks rather than throttles.

*Disproof:* Refuted when a brief spike is blocked identically to a sustained burst with no allowance at a lower current rate, so the rule blocks rather than throttles. The distinguishing check is the behaviour for the brief spike versus the sustained burst at the same configured maximum.

**API rate limit bypass via header is a variant where a rate limiting header such as X-Forwarded-For can be spoofed to reset the per-IP rate limit counter.**

Mechanism: rate limiting keyed by a client-supplied header lets an attacker rotate that header value to bypass the rate limit for each new value. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when rotating the client header value does not reset the counter and the rate limit still triggers for the same authenticated account.

**Distributed rate limit bypass is a variant where rate limiting per single IP can be bypassed by distributing requests across many source IPs.**

Mechanism: rate limiting that counts per single IP is bypassed when requests are distributed across many IPs, each staying under the per-IP rate limit. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the rate limit is enforced per account or globally and distributed requests still trigger throttling for that account.

**A rate limiting variant distributes requests across many source addresses, so a per-IP throttle never triggers and a login endpoint can be brute-forced at aggregate speed.**

The sub-form is distributed rate-limit bypass: rate limiting can be based on offending IPs, so limiting by a single source address fails when requests originate from many addresses. The probe sends login attempts from multiple source addresses and compares the throttle response with a single-source baseline, verifying the variant when the distributed attempts remain unthrottled while the single source is throttled. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the distributed attempts are throttled at the account or endpoint level and match the single-source baseline, showing limiting is not per-IP only.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.rate_limit.auto.01` — rate_limit: observe, exercise, confirm (goal: `Establish, exercise and confirm a rate_limit condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a rate_limit finding until it is distinguished from the adjacent behaviour this class also covers. "A limit that is set too generously does not fail closed: once the configured request limit is reached the server begins offloading or queueing new requests, and at peak rates the queue itself overflows and requests are discarded, so the..." and "Throttling a single expensive operation per client is a distinct control from limiting overall request frequency, so an endpoint that validates an OTP or issues a password-recovery token stays abusable even when a global per-timeframe..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A limit that is set too generously does not fail closed: once the configured request limit is reached the server begins offloading or queueing new requests, and at peak rates the queue itself overflows and requests are discarded, so the...

Adjacent behaviour that produces the same observable result: Throttling a single expensive operation per client is a distinct control from limiting overall request frequency, so an endpoint that validates an OTP or issues a password-recovery token stays abusable even when a global per-timeframe...

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Throttling a single expensive operation per client is a distinct contr" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a rate_limit finding until it is distinguished from the adjacent behaviour this class also covers. "Throttling a single expensive operation per client is a distinct control from limiting overall request frequency, so an endpoint that validates an OTP or issues a password-recovery token stays abusable even when a global per-timeframe..." and "A high volume of failed logon attempts followed by a single success from the same user, host or timeframe is the log signature that separates throttled spraying from a user's own typo, and it is only visible if authentication failures are..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Throttling a single expensive operation per client is a distinct control from limiting overall request frequency, so an endpoint that validates an OTP or issues a password-recovery token stays abusable even when a global per-timeframe...

Adjacent behaviour that produces the same observable result: A high volume of failed logon attempts followed by a single success from the same user, host or timeframe is the log signature that separates throttled spraying from a user's own typo, and it is only visible if authentication failures are...

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A high volume of failed logon attempts followed by a single success fr" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
**Hypothesis:** A 200 on the 101st login attempt proves there is no rate limiting
- Invalidated by: the later attempts returned 429 with a retry delay and a progressively slower response, so throttling was in effect despite the early 200s
- **Rejection rule:** a 200 early in a burst is not the absence of limiting; require the later attempts in the same burst to remain unthrottled before claiming no rate limit

**Hypothesis:** A lockout after 5 failures proves the account can be locked out by anyone
- Invalidated by: the legitimate owner next correct login succeeded and the lockout applied only to the tester source address, so no account-wide lockout was reachable
- **Rejection rule:** a lockout signal is not an account lockout until the owner own correct login is denied; test the owner session, not just the attacker

**Hypothesis:** A captcha appearing after a few failures proves brute force is prevented
- Invalidated by: the captcha was required on every subsequent attempt and submissions without it were rejected, so the control actually gated the login endpoint
- **Rejection rule:** a captcha appearance is not prevention; require automated attempts without solving it to be rejected before claiming brute force is prevented

**Hypothesis:** Different response times for valid and invalid usernames prove username enumeration
- Invalidated by: the response times overlapped across repetitions and both paths performed the same password check, so the timing difference was noise not enumeration
- **Rejection rule:** a single timing sample is not enumeration; require a consistent, repeatable differential between valid and invalid accounts before reporting

## Validation

**Per-resource request counting that keys limits on a single resource, the whole server, or a set of servers distinguishes a targeted limit from a global throttle, because the key determines which bursts share a bucket.**

Test procedure: record the response for concurrent requests to a single resource as the baseline, then repeat the burst against a second resource and against the whole server and compare which bucket throttles first against a low-rate control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A limit that throttles the second resource when only the first was burst shows the key was global rather than per-resource.

*Disproof:* Refuted when bursts against distinct resources share one bucket and throttle together while the server-wide rate is low, so the limiting key is global rather than per-resource. The distinguishing check is which resource receives the throttled response when only one resource was bursted.

**Exceeding the subscription call rate that returns 429 Too Many Requests proves the API rate limit is enforced, because the caller inside the rate receives success while the caller over the rate receives the throttled status.**

Test procedure: record the response for calls inside the subscription rate as the baseline, then exceed the call rate and compare the status and retry header against the baseline and against a zero-call control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A subscription that exceeds the configured rate without a 429 response shows the policy was not applied to that subscription.

*Disproof:* Refuted when calls past the subscription rate still receive success responses with no 429 or retry interval signal, so the policy was not enforced. The distinguishing check is the status for over-rate calls versus the inside-rate baseline.

**Login throttling that enforces a maximum number of password attempts blocks credential guessing because repeated failures trigger a throttled response instead of another password check.**

Test procedure: record the response for a single failed login as the baseline, then submit repeated failed logins past the stated maximum and compare the status and lockout or throttling response against the baseline and against a successful login as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A throttled login that still returns the same success-path response as the baseline shows the limit was not enforced at that endpoint.

*Disproof:* Refuted when repeated failed logins past the maximum still receive a normal password check response with no throttling or lockout signal, so the attempt cap was not enforced. The distinguishing check is the response status and body for the over-limit attempts versus the baseline single-failure response.

**A 429 Too Many Requests status proves rate limiting is enforced when a client exceeds the configured request rate, because the status changes from success to throttled after the threshold.**

Test procedure: record the response for a request inside the limit as the baseline, then send requests past the configured rate and compare the status code and retry signal against the baseline and against an untouched endpoint as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A burst that never yields 429 while other traffic continues shows the limit is missing at that endpoint.

*Disproof:* Refuted when requests past the configured rate still receive a success status with no 429 or throttling signal, so the endpoint did not enforce a limit. The distinguishing check is the status for the over-rate burst versus the inside-limit baseline.

**A rate limiter built on a fixed-window counter zeroes its tally when the window rolls rather than carrying it forward, so a client that spends its full allowance in the last seconds of one window and again in the first seconds of the next delivers close to twice the documented per-period allowance inside a fraction of the period, and no single window ever exceeds the ceiling.**

The counter is keyed to the period, not to the request: a fixed-window limiter divides time into discrete blocks, increments one counter per block, and zeroes that counter when the next block starts, so nothing carries across the boundary and the control is per-window rather than per-interval. Test it by differential burst, not by a single probe. Read the documented limit N and period P from the endpoint's own documentation or from a remaining-quota or Retry-After response header, then send a baseline burst of N requests placed entirely inside one window and record how many succeed. Repeat the same N-request burst so that it straddles the boundary (N in the last instants of one window, N in the first instants of the next) and compare the totals. A window reset is confirmed when the straddling run returns roughly 2N successes while no individual window's tally exceeded N, and it is confirmed again when a remaining-quota header jumps back to its full value at the boundary instead of decaying continuously across it. Report the ratio of straddling throughput to mid-window throughput rather than the mere presence of a limit: a fixed-window limiter still refuses once its own counter fills, so one unrepeated burst never shows the weakness, and the same ratio is what distinguishes a rolling-window or token-bucket implementation that holds its state across the boundary.

*Disproof:* Refuted if the straddling burst is refused at exactly the count a mid-window burst of the same size is refused, or if a remaining-quota or reset indicator on the endpoint response never returns to full at any boundary and instead decays continuously across it, or if the limiter's state survives the boundary as a token bucket or a sliding-window log. A token bucket whose burst capacity is at least N also passes a 2N burst, so the disproof is the refill behaviour across the boundary, not the refusal count.

**Login rate limiting is proved by submitting repeated failed login attempts and observing whether the server throttles, locks, or delays after a threshold.**

Mechanism: rate limiting on login should throttle repeated failed attempts, so a sequence of failed logins that never throttles shows missing rate limiting. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when repeated failed logins trigger a 429, CAPTCHA, or account lock after a small number of attempts, matching the throttling baseline.

## Impact

**Missing throttling on a security-relevant operation is unbounded resource consumption (CWE-770) exploitable with plain repeated requests, and a limit set too generously does not fail closed.**

CWE-770 defines the weakness as a product that allocates a reusable resource per actor without imposing intended restrictions on the size or number of resources that can be allocated, and API4:2023 names the same gap in the API form: APIs that do not limit client interactions or resource consumption, with a crafted request carrying a parameter that controls the number of returned resources identifying it (batched operations too). The probe needs no credentials: send an ordinary request that names a large page size, deep batch or large body and watch the server's memory, CPU and response time rather than its status code. A limit that is set too generously does not fail closed: once the configured request limit is reached the server offloads or queues new requests, and at peak rates the queue overflows so the value of the limit is the availability control, not the throttle.

*Disproof:* Refuted if every oversized request is refused with 413 before any allocation and repeating the same request produces no growth in server-side resource use, or if a single unprivileged account cannot raise its own ceiling by re-authenticating, changing address, or issuing a second session.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1110/>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
  - <https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html>
- **cwe.mitre.org** (taxonomy)
  - <https://cwe.mitre.org/data/definitions/770.html>
- **cyber-security.wiki** (writeup)
  - <https://cyber-security.wiki/docs/application-security/Web-Rate-Limiting/>
- **dev.to** (research)
  - <https://dev.to/rxkov/rate-limiting-fails-in-production-because-it-counts-the-wrong-dimension-61c>
  - <https://dev.to/rxkov/working-rate-limiters-key-on-raw-paths-routers-normalize-after-3o1p>
- **developer.konghq.com** (docs)
  - <https://developer.konghq.com/plugins/rate-limiting>
  - <https://developer.konghq.com/plugins/rate-limiting-advanced>
- **developers.cloudflare.com** (docs)
  - <https://developers.cloudflare.com/waf/rate-limiting-rules/>
- **en.wikipedia.org** (docs)
  - <https://en.wikipedia.org/wiki/Rate_limiting>
- **github.com** (research)
  - <https://github.com/Turbootzz/vaultwarden-secrets-api/issues/29>
  - <https://github.com/aj-omanai/1st/blob/main/anthropic-cybersecurity-skills/skills/performing-api-rate-limiting-bypass/SKILL.md>
  - <https://github.com/aw-junaid/bug-bounty/blob/main/resources/cheatsheets/API%20Security.md>
- **havbay.gitbook.io** (writeup)
  - <https://havbay.gitbook.io/0xhavbay/web-security/http-attacks/parameter-pollution>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/azure/api-management/rate-limit-policy>
  - <https://learn.microsoft.com/en-us/azure/architecture/patterns/throttling>
- **owasp.org** (taxonomy)
  - <https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/>
- **payloadplayground.com** (research)
  - <https://payloadplayground.com/blog/rate-limit-bypass-techniques>
  - <https://payloadplayground.com/cheatsheets/rate-limit-bypass>
- **raw.githubusercontent.com** (standard)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **red.tymyrddin.eu** (research)
  - <https://red.tymyrddin.eu/docs/grounds/api/notes/evade>
- **redis.io** (docs)
  - <https://redis.io/tutorials/howtos/ratelimiting>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc6585>
  - <https://www.rfc-editor.org/rfc/rfc7231>
- **upstash.com** (docs)
  - <https://upstash.com/docs/redis/sdks/ratelimit-py/algorithms>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
