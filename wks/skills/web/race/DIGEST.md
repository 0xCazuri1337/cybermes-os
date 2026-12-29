<!-- GENERATED from db/wks.db — do not edit -->
# Race Conditions

> surface: `api` · CWE: CWE-367 · OWASP: A04:2021
> maturity: **mature** — 33 items, 33 supported, 5 FP rules, 2 chains

Server-side state is read and acted upon non-atomically, so concurrent requests observe a check result that another request has already invalidated.

**Aliases:** race condition, toctou, time of check time of use, double spend, concurrent request limit bypass

## Prerequisite

- **Checkout endpoints that validate payment and confirm the order as two steps of one request leave the cart mutable inside that window.**  
  `high_confidence` · score 0.861 · disproved by: If the order row snapshots line items at payment validation, later cart writes never reach the confirmed order and paid total equals shipped total.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/> · <https://portswigger.net/web-security/race-conditions>
- **A race is exploitable only where state is checked, acted on, then persisted in a separate step, and the limit is app logic rather than a DB constraint.**  
  `high_confidence` · score 0.8335 · disproved by: If check and write run in one transaction or a UNIQUE index on redemptions rejects the second insert, there is no sub-state and no window.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>

## Signal

- **Responses exposing a remaining/quantity counter, or endpoints returning 200 once then an error on immediate replay, mark a limited resource.**  
  `high_confidence` · score 0.9125 · disproved by: If a second identical sequential call returns the same 200 with a merely decremented counter, the resource is multi-use and no race exists.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions> · <https://portswigger.net/web-security/logic-flaws/examples>

## Technique

- **Sequence races - one request type in a burst followed immediately by a second request type - catch multi-endpoint windows that single-endpoint bursts miss.**  
  `high_confidence` · score 0.861 · disproved by: If only one order in the burst carries the discount and later orders show the full price, the two windows never aligned and no chain occurred.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/> · <https://portswigger.net/web-security/race-conditions>
- **Lost update: two concurrent read-modify-writes on a balance or quantity field let one thread's write silently clobber the other's, producing last-writer-wins drift.**  
  `high_confidence` · score 0.854 · disproved by: If 10 concurrent 10-unit debits from 100 leave exactly 0, the debit is atomic (single UPDATE ... SET x = x - 10 WHERE x >= 10) and no lost update occurred.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://redis.io/docs/latest/develop/using-commands/transactions/> · <https://www.postgresql.org/docs/current/transaction-iso.html>
- **TOCTOU (CWE-367): a check-then-act race where a second operation uses a stale value of what the first check returned, surviving fixes that close the obvious race.**  
  `high_confidence` · score 0.8495 · disproved by: Refuted when the act re-reads and re-validates rather than using the earlier value, so a change between check and act causes refusal instead of success; when the pair is genuinely atomic at the storage layer, as a compare-and-swap or a conditional write; when the resource being acted on is not attacker-influenceable between the two operations.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://cwe.mitre.org/data/definitions/370.html> · <https://portswigger.net/web-security/race-conditions>
- **** A payment / refund endpoint that stores the `Idempotency-Key` result but does not bind it to the request body hash lets a retry with the same key and a different amount/endpoint replay overwrite or double-charge instead of returning the original cached result or a 409.**  
  `high_confidence` · score 0.8385 · disproved by: ** If the same key with a different body always yields 409 (or the original cached result with no second ledger entry), and concurrent same-key calls produce exactly one committed debit, there is no idempotency-key binding gap.
  sources: <https://aniljaiswal.com/blog/idempotency-keys-payment-apis> · <https://coreinnovate.co/blog/building-idempotent-payment-apis> · <https://factlen.com/news/how-client-generated-idempotency-keys-and-atomic-locks-prevent-duplicate-api-deb-36899-def33bcb>
- **Fire a fixed 20-30 request parallel burst on one gate rather than a naive two-request race, to absorb server-side jitter.**  
  `high_confidence` · score 0.8335 · disproved by: If 20 parallel calls return the same outcome count as one sequential call, the requests never overlapped and the window was missed.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>
- **Fire a fixed 20-30 request parallel burst on one gate rather than a naive two-request race, to absorb server-side jitter; two requests usually suffice to prove impact.**  
  `high_confidence` · score 0.8215 · disproved by: If 20 parallel calls return the same outcome count as one sequential call, the requests never overlapped and the window was missed.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://portswigger.net/web-security/race-conditions> · <https://portswigger.net/web-security/logic-flaws>
- **** A single-use code / referral endpoint behind GraphQL that batches N operations per HTTP request checks “already used” per operation within the same request but commits only at end-of-request, so N aliased operations inside one batch all pass the check and commit multiple redemptions.**  
  `high_confidence` · score 0.8085 · disproved by: ** If a batch of N fields redeeming the same code results in exactly one success and N-1 “already used” errors (verified by a follow-up account read), there is no batch race.
  sources: <https://github.com/ethicalrohitt/hackerone-reports/blob/main/TOPRACECONDITION.md> · <https://www.assumed-breach.com/blog/graphql-authz> · <https://zeriflow.com/blog/race-condition-web-security-guide>
- **Two concurrent read-modify-writes on a balance or quantity field let one thread's write silently clobber the other's, producing last-writer-wins drift.**  
  `high_confidence` · score 0.806 · disproved by: If 10 concurrent 10-unit debits from 100 leave exactly 0, the debit is atomic (single UPDATE ... SET x = x - 10 WHERE x >= 10) and no lost update occurred.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>
- **two concurrent redemptions of one coupon both succeed**  
  `high_confidence` · score 0.8 · disproved by: the used counter advances once per success
  sources: <https://example.com/coupon>
- **A race condition (CWE-362) is a code sequence requiring temporary exclusive access to a shared resource while a timing window exists in which another concurrent code sequence can modify it.**  
  `high_confidence` · score 0.77 · disproved by: Refuted where there is no timing window: the resource was accessed by a single sequence only, the shared resource is not actually shared across threads, no concurrent write raced the read, or an authoritative source shows the described interleaving cannot occur.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://portswigger.net/web-security/race-conditions>

## Test

- **Race condition on a single-use coupon is proved by submitting the same coupon concurrently and observing it accepted more than once.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when concurrent coupon submissions result in only one acceptance and the rest are rejected as already used.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>
- **To decide this case, observe: Discard the race-condition report when the double effect appeared in a single interleaved pair and does not recur over dozens of repetitions, because one anomalous outcome is indistinguishable from scheduler noise and from your own client's retry.**  
  `high_confidence` · score 0.909 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fprule.single_interleaved_pair_is_not_a_race) states the full boundary.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://portswigger.net/web-security/race-conditions> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
- **A race condition test is proven when parallel requests inside the race window let a user claim a one-time discount multiple times, because concurrent checks pass before the discount is marked used.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when parallel requests yield only one successful claim matching the sequential baseline, so no collision occurred. The distinguishing check is the parallel claim count versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/366.html> · <https://portswigger.net/web-security/race-conditions>
- **To decide this case, observe: Put a unique nonce in each request and confirm all 20 appear in responses from the same origin with distinct upstream timings.**  
  `high_confidence` · score 0.9045 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (race.fp.verify_concurrency_reached_origin) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/> · <https://portswigger.net/web-security/race-conditions>

## Validation

- **A race condition validation is proven when multiple threads interact with the same data at the same time and cause unintended behavior, because the collision happens inside the race window.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when concurrent operations return the same result as the single-threaded baseline and match the locked control, so no race occurred. The distinguishing check is the concurrent result versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/366.html> · <https://portswigger.net/web-security/race-conditions>
- **Prove the race by breaking an invariant single-threaded use cannot reach: negative balance, two votes from one account, more items shipped than paid for.**  
  `high_confidence` · score 0.8965 · disproved by: If sequential repeats return 409 and the parallel run leaves the invariant intact, the invariant is enforced and there is no race.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/logic-flaws/examples>
- **A race is proven when N parallel identical calls all return success yet the guarded counter advanced by exactly one.**  
  `high_confidence` · score 0.8335 · disproved by: If the counter incremented once per success (20 increments for 20 successes), the limit was enforced atomically and no race occurred.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>

## Fp Rule

- **Reject the finding if your requests were serialised by tooling or if you measured a CDN/cache instead of the application.**  
  `high_confidence` · score 0.861 · disproved by: If per-request nonces all come back from the origin with distinct timings, the requests did overlap in the app and the cache theory is dead.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/>

## Evidence

- **The damaging form of a race is proven when an invariant that admits exactly one winner - a single remaining seat, one discount per order, one balance to spend - is satisfied twice by concurrent requests, because the response bodies show two winners and the persisted state shows the duplicated spend.**  
  `high_confidence` · score 0.9365 · disproved by: The claim is false when only one of the concurrent requests is granted the resource and the others receive an explicit conflict, refusal or retry signal, which is the behaviour a correct allocation must show. It is also false where the duplicated effect is intentional and idempotent - applying the same discount to the same order twice is designed behaviour - where the two responses belong to different users who were each entitled to their own allocation, and where the apparent double-spend is a display-layer artefact such as a cached total rather than a persisted balance.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://redis.io/docs/latest/develop/using-commands/transactions/> · <https://www.postgresql.org/docs/current/transaction-iso.html>
- **A concurrent attempt that is deliberately aborted is the disproof of the finding: when one of two simultaneous writes is rejected because the value it read had changed, the endpoint enforced its invariant atomically and the race does not exist.**  
  `high_confidence` · score 0.909 · disproved by: The disproof is void - the race stands - when both writes are applied despite the second having observed a changed value, which means the check was not enforced; when the abort is only advisory and the caller proceeds on a stale read anyway; when the comparison key is unrelated to the value actually written, so nothing that mattered was watched; and when the two requests were never concurrent in the relevant sense, one having fully completed and committed before the other read.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://redis.io/docs/latest/develop/using-commands/transactions/> · <https://sqlite.org/isolation.html>
- **A race condition is proven when two requests issued concurrently against the same object both return success but the final state reflects only one of the two intents, because the read that decided what to write and the write itself were not atomic.**  
  `high_confidence` · score 0.909 · disproved by: The claim is false when the final state accounts for every concurrent intent, which is what a correct implementation should produce - a compare-and-set, a unique constraint, a serialisable transaction, or an atomic single-key increment. It is also false where the two writes genuinely did not overlap in time, where the endpoint serialises them by design, where the writes target different objects and were never in contention, and where the apparent loss is an artefact of the test harness - a client-side rate limit, a queue that dropped a request while still reporting success, or a caching layer serving a stale read.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://redis.io/docs/latest/develop/using-commands/transactions/> · <https://www.postgresql.org/docs/current/transaction-iso.html>
- **A check-then-act sequence - validate a permission, a price, a state flag or a balance, then act on the value that check returned - is proven exploitable when acting on the earlier value succeeds after the check, because the artifact is a state transition that the check that was supposed to authorise it no longer describes.**  
  `high_confidence` · score 0.8815 · disproved by: The claim is false when the act re-reads and re-validates rather than using the earlier value, so a change between check and act causes refusal instead of success; when the pair is genuinely atomic at the storage layer, as a compare-and-swap or a conditional write; when the resource being acted on is not attacker-influenceable between the two operations; and when the observed transition is one the endpoint is entitled to perform regardless of the check's outcome, in which case the check was advisory and no invariant was violated.
  sources: <https://cwe.mitre.org/data/definitions/362.html> · <https://cwe.mitre.org/data/definitions/370.html> · <https://www.postgresql.org/docs/current/transaction-iso.html>

## Impact

- **Race impact scales with what the single-use resource gates: money, stock, or a security control - and it is often under-detected.**  
  `high_confidence` · score 0.8335 · disproved by: If the raced action caused no money, stock or control bypass and downstream records match normal single-use behaviour, the demonstrated impact is negligible.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/>

## Variant

- **Balance race is a variant where concurrent transfer requests each pass a balance check before any debit is applied, overdrawing the account.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when concurrent transfers are serialized by locking and the total debited never exceeds the starting balance.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>
- **OTP race is a variant where concurrent OTP verification requests all pass before the OTP is invalidated, allowing multiple uses.**  
  `high_confidence` · score 0.916 · disproved by: Refuted when concurrent OTP submissions result in only one success and the OTP is invalidated for the rest.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>

## Bypass

- **Bypass: idempotency keys scoped per session (rather than per operation) allow duplicate application because the uniqueness check is not exclusive across the raced window.**  
  `high_confidence` · score 0.8815 · disproved by: If the second request with the identical key returns the original stored response and only one token.used_at row exists, consumption was atomic and the key is enforced per operation (session-scoped or not).
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/> · <https://portswigger.net/web-security/race-conditions> · <https://redis.io/docs/latest/develop/using-commands/transactions/>
- **Bypass: single-use token consumption flag written after the side effect - replaying the privileged action in parallel before the flag commits wins the race.**  
  `high_confidence` · score 0.8495 · disproved by: If the second request with the identical key returns the original stored response and only one token.used_at row exists, consumption was atomic and the key is enforced per operation.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/> · <https://portswigger.net/web-security/race-conditions>
- **Single-use tokens whose consumption flag is written after the side effect, or idempotency keys scoped per session instead of per operation, lose the race deterministically.**  
  `high_confidence` · score 0.8335 · disproved by: If the second request with the identical key returns the original stored response and only one token.used_at row exists, consumption was atomic and the key is enforced per operation.
  sources: <https://cwe.mitre.org/data/definitions/367.html> · <https://portswigger.net/web-security/race-conditions>

## Chain Link

- **Chain: a limit-overrun race chained into a financial or fulfilment effect - oversold stock, duplicated fulfilment, repeated referral credit - converts the bug into a payable finding.**  
  `high_confidence` · score 0.85 · disproved by: If the 20 raced checkouts all charged the undiscounted total and the promo ledger shows a single redemption, the race produced no financial gain and the chain does not hold.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/> · <https://portswigger.net/web-security/race-conditions> · <https://hackerone.com/reports/1717650>
- **Chaining a limit-overrun race into a financial or fulfilment effect - oversold stock, duplicated fulfilment, repeated referral credit - is what converts the bug into a payable finding.**  
  `high_confidence` · score 0.806 · disproved by: If the 20 raced checkouts all charged the undiscounted total and the promo ledger shows a single redemption, the race produced no financial gain and the chain does not hold.
  sources: <https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/> · <https://portswigger.net/web-security/race-conditions>

## False-positive rules

- **Hypothesis:** Two simultaneous coupon redemptions both succeeded
  - **Invalidated by:** The sequential baseline produced the identical result, and per-request nonces were distinct, so the requests never overlapped at the origin
  - **Rule:** Prove concurrency before claiming a race: single-threaded baseline plus distinct origin timings, otherwise you measured your own tooling

- **Hypothesis:** Reject the finding if your requests were serialised by tooling or if you measured a CDN/cache instead of the application.
  - **Invalidated by:** If per-request nonces all come back from the origin with distinct timings, the requests did overlap in the app and the cache theory is dead.
  - **Rule:** Reject the finding if your requests were serialised by tooling or if you measured a CDN/cache instead of the application.

- **Hypothesis:** Two simultaneous referral submissions both returning 200 prove double-referral credit
  - **Invalidated by:** the sequential baseline produced the same count and per-request nonces were distinct, so the requests never overlapped at the origin
  - **Rule:** parallel 200s are not a race; require a persisted double-credit plus proof the requests overlapped at the origin before reporting a race

- **Hypothesis:** Two parallel balance decrements each returning 200 prove double-spend
  - **Invalidated by:** the persisted ledger showed a single decrement with one winner and one conflict rejection, so no double-spend persisted
  - **Rule:** an optimistic response is not a double-spend; require the persisted ledger to show both decrements before reporting a race

## Related classes (via chains)

- `bizlogic` Business Logic Flaws (3 chains)
