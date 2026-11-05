<!-- GENERATED from db/wks.db — do not edit -->
# Business Logic Flaws

> surface: `business` · CWE: CWE-840 · OWASP: A04:2021
> maturity: **mature** — 37 items, 37 supported, 9 FP rules, 2 chains

The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.

**Aliases:** business logic, workflow bypass, price manipulation, coupon abuse, purchase flow manipulation

## Prerequisite

- **A business-logic flaw in a multi-step workflow exists when the server does not require the steps in order and does not roll back the actions a partially completed step already spawned.**  
  `high_confidence` · score 0.874 · disproved by: The server rejects any out-of-order or out-of-sequence request to a later step, and every effect produced by an incomplete step is reverted when the step is abandoned, cancelled or its transaction is rolled back.
  sources: <https://cwe.mitre.org/data/definitions/841.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>

## Technique

- **A numeric business rule validated only as within-an-upper-bound passes for a negative input, so a balance check approves a transfer that moves funds in the opposite direction to the one requested.**  
  `high_confidence` · score 0.96 · disproved by: The server rejects values below a stated lower bound, coerces the amount to an unsigned or fixed-point type before the comparison, or re-derives the amount server-side rather than trusting the submitted parameter.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws/examples>
- **A once-per-transaction limit enforced only in the forward UI flow is bypassed by navigating back to the discount step, because the server-side count is not tied to the transaction.**  
  `high_confidence` · score 0.9015 · disproved by: The applied-discount set is stored server-side against the transaction id and the checkout step recomputes it, so returning to the discount page cannot add a second entry and the tendered total reflects only the permitted one.
  sources: <https://cwe.mitre.org/data/definitions/837.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits>
- **An endpoint that encrypts attacker-controlled input with the server's key and returns the ciphertext becomes an oracle whenever another endpoint accepts ciphertext under the same algorithm.**  
  `high_confidence` · score 0.869 · disproved by: No other input in the application accepts data encrypted under the same key and algorithm, or the encryption is bound to a per-session or per-record context so a ciphertext produced by the oracle is not accepted elsewhere.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws/examples>
- **When a workflow grants a durable credit at an intermediate step and does not roll it back on cancellation, an attacker accumulates credit by repeatedly starting a transaction and abandoning it without ever paying.**  
  `high_confidence` · score 0.844 · disproved by: The intermediate step reserves rather than grants the credit, and the reservation is released when the transaction is cancelled, so the account balance is unchanged after a start-then-abandon cycle.
  sources: <https://portswigger.net/web-security/logic-flaws> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
- **Kettle's HTTP/2 single-packet attack plus the Aug 2024 `@ryotkak`/h2spacex extension (10,000 requests in ~166ms) collapses the race window from hours to seconds, making single-use / limit-overrun (coupon, voucher, credit) reliably exploitable where sequential testing shows nothing.**  
  `high_confidence` · score 0.82 · disproved by: ** Parallel burst and sequential baseline produce identical rejection and the read-back counter advances by exactly one (server serialises / idempotency key) — no overrun differential.
  sources: <https://portswigger.net/web-security/race-conditions> · <https://breachvex.com/learn/business-logic>
- **When the application authorises on the domain extracted from an email address, differing parsers let an address that passes validation be interpreted as a different domain, granting access to the restricted area.**  
  `high_confidence` · score 0.814 · disproved by: A single canonical, RFC-conformant parser is used for both registration-time validation and every later authorisation decision, so the domain used for the access decision is byte-identical to the one that was validated.
  sources: <https://cwe.mitre.org/data/definitions/178.html> · <https://portswigger.net/web-security/logic-flaws/examples>
- **Weaknesses in this category identify some of the underlying problems that commonly allow attackers to manipulate the business logic of an application.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Weaknesses in this category identify some of the underlying problems that common”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
- **Comments: The "Business Logic" term generally reflects product-specific logic errors that can be characterized by various weaknesses related to issues such as access control, workflow, input validation, etc.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Comments: The "Business Logic" term generally reflects product-specific logic er”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
- **The "Business Logic" term is generally used to describe issues that require domain-specific knowledge or "business rules" to determine if they are weaknesses or vulnerabilities, instead of legitimate behavior.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The "Business Logic" term is generally used to describe issues that require doma”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
- **Business Logic Abuse Top 10 (2025) formalises CWOB — running a workflow's final step before prior steps complete across distributed commands / unguarded sub-states — and MTV — deferring/omitting transition checks so later endpoints can be called directly. Not covered by DIGEST's single-user skip-step test.**  
  `high_confidence` · score 0.79 · disproved by: ** The server enforces a state machine on every transition (concurrent final-step call is rejected / queued until prerequisites commit); a direct final-step submission leaves state unchanged.
  sources: <https://owasp.github.io/www-project-top-10-for-business-logic-abuse/> · <https://www.semanticscholar.org/paper/Business-Logic-Vulnerabilities-in-the-Digital-Era:-Metin-Wynn/9b25bb54cba0f0b02aa7258fb5cfdcdfd5a99554>
- **** A payment state machine where `capture` and `refund` are separate endpoints with only an application-level “not already refunded” check lets two concurrent requests — one capture, one refund — both pass the check before either persists state, producing both a captured payment and a refunded credit.**  
  `high_confidence` · score 0.7835 · disproved by: ** If concurrent capture+refund always results in exactly one persisted end-state (either captured or refunded, never both, verified by a follow-up fetch of the payment state), there is no cross-endpoint race on that object.
  sources: <https://aniljaiswal.com/blog/idempotency-keys-payment-apis> · <https://factlen.com/news/how-client-generated-idempotency-keys-and-atomic-locks-prevent-duplicate-api-deb-36899-def33bcb> · <https://www.sourcery.ai/security/categories/race_conditions>
- **25% of mitigated attacks were sophisticated bots abusing business logic; 44% of advanced bot traffic targeted APIs (2024), with AI-assisted low-and-slow price/parameter tampering via misconfigured third-party integrations — at scale, mimicking legitimate users, distinct from manual logic flaws.**  
  `high_confidence` · score 0.74 · disproved by: ** Bot traffic shows no unauthorised workflow / abnormal API sequence and the persisted total/balance matches the server-recomputed baseline; the echoed client figure is display-only.
  sources: <https://deepstrike.io/blog/bot-attack-statistics> · <https://www.imperva.com/resources/reports/Imperva_2025_BadBotReport_v09.pdf>

## Test

- **Business logic workflow bypass is proved by skipping a required step in a workflow and observing the final step succeed without that step.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when skipping the required step causes the final step to fail and the workflow state remains at the skipped step.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **A business logic flaw is proven when a transaction completes without going through the intended purchase workflow steps, such as payment or confirmation, and the resulting order is accepted.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the skipped-step submission is rejected and no order is created, so the server enforces the workflow order The distinguishing check is the order state after a direct final-step submission versus the order state after the full intended workflow If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **To decide this case, observe: Discard the report that says the endpoint validates nothing only when you could not establish the intended rule: without a stated cap, a documented maximum, or a control request showing the server enforces one, a large accepted amount proves nothing about a missing check.**  
  `high_confidence` · score 0.9205 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fprule.absent_business_rule_needs_a_stated_rule) states the full boundary.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
- **To decide this case, observe: Now issue multiple requests to that same endpoint in quick succession and see whether you can overrun the limit, which is the procedure the web-security curriculum describes.**  
  `high_confidence` · score 0.8885 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.validation.single_use_redemption_sequential_then_parallel) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
- **To decide this case, observe: The lookalike: you submit an order with quantity 99 or a 90 percent discount field, the response body echoes your figure back in a price or total field, and it is filed as business-logic manipulation.**  
  `high_confidence` · score 0.885 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fp_rule.client_supplied_price_displayed_back_is_not_bypass) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions> · <https://portswigger.net/web-security/logic-flaws>
- **To decide this case, observe: A reportable finding needs three things together: a stated rule the application is supposed to enforce, an observed deviation from it, and a consequence.**  
  `high_confidence` · score 0.869 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fp_rule.scanner_output_alone_is_not_a_logic_finding) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>

## Validation

- **A limit-overrun or single-use business-logic claim is confirmed only when parallel requests to the same single-use endpoint succeed where an identical sequential sequence fails, proving the limit was overrun rather than merely exercised twice.**  
  `high_confidence` · score 0.952 · disproved by: Refuted when a sequential two-request baseline produces the identical rejection as the parallel burst, or when the read-back counter advanced by exactly one across the concurrent burst with origin timestamps showing the requests were serialised; without a sequential-versus-parallel differential there is no overrun.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
- **A business logic flaw is proven when a negative quantity or price parameter produces a credit or a reduced total, showing the server accepts values outside the intended domain.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when negative quantities and prices are rejected or clamped to zero and the total never decreases below the baseline, so the domain is enforced server-side The distinguishing check is the cart total after a negative-quantity request versus the baseline cart total for the same item If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>

## Fp Rule

- **An oversized refund, credit, or payout accepted without a domain rule is a hypothesis, not a finding, until you state the rule the server should have enforced.**  
  `high_confidence` · score 0.945 · disproved by: If the same over-limit request is rejected with 4xx on a second attempt, or the amount was clamped to a documented maximum and the difference is only in what the response echoes back, there is no missing rule and the original report was a false positive after all.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/from-detection-to-validation-fixing-broken-vulnerability-workflows>
- **A concurrent-request test showing a duplicated result once, with no repeated-sample baseline, is a hypothesis; it survives only when the effect reproduces across many trials.**  
  `high_confidence` · score 0.929 · disproved by: If the server enforces a uniqueness constraint or an idempotency key on the endpoint, the second request returning 409 Conflict is the control working, and the race claim is a false positive produced by a client that did not read the rejection as a rejection.
  sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
- **A price, discount, or total that the server echoes back from the client request body without independently recomputing it is a finding only when the echoed figure is the figure that is charged, otherwise it is a display-only reflection of untrusted input.**  
  `high_confidence` · score 0.8885 · disproved by: Refuted when the authoritative charge, credit, or entitlement is computed server-side from a stored price or entitlement table and the echoed client figure is never read by the settlement path; a reflection that no downstream consumer trusts cannot move money.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
- **A logic flaw reported by an automated scanner with no stated business rule and no reproduced invariant violation is not a finding, because the weakness class is defined as not automatically detectable.**  
  `high_confidence` · score 0.833 · disproved by: The report supplies a stated business rule, a concrete request sequence that violates it, and evidence the violation persisted, so the claim rests on reproduced invariant violation rather than on tool output.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **Submitting a value outside the range a legitimate user would enter is a probe, not a finding, unless it changes a persisted outcome or reaches a code path the UI does not expose.**  
  `high_confidence` · score 0.8055 · disproved by: The server normalises, clamps or type-coerces the out-of-range value to a semantically in-range value, and no persisted record, balance, or reached code path differs from the one produced by the corresponding legal input.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws/examples>

## Evidence

- **A convincing observation for this class is: What legitimately does not clear the bar is a response difference, a status code, or a parameter a scanner rated unusual, with no invariant shown to be violated.**  
  `high_confidence` · score 0.869 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (bizlogic.fp_rule.scanner_output_alone_is_not_a_logic_finding) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **A convincing observation for this class is: Read the outcome back from an independent session rather than trusting the response body: query the code's used counter, the account's credit balance, or the reservation table.**  
  `high_confidence` · score 0.8335 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (bizlogic.validation.single_use_redemption_sequential_then_parallel) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
- **A convincing observation for this class is: The lookalike: you submit an order with quantity 99 or a 90 percent discount field, the response body echoes your figure back in a price or total field, and it is filed as business-logic manipulation.**  
  `high_confidence` · score 0.8335 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (bizlogic.fp_rule.client_supplied_price_displayed_back_is_not_bypass) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>

## Variant

- **A business logic variant skips a workflow step, so a transaction completes without going through the intended purchase process because the application never enforces the step sequence on the server.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the direct final-step request is rejected as out of sequence and only the full workflow completes, showing the sequence is enforced.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **Business logic price bypass is a variant where a negative quantity or price in a request changes the order total in the user favor.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a negative price is rejected and the order total is computed from the server-side product price.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **A business logic variant trusts a client-supplied price or total, so editing the price field in the request changes what the server charges for the same item.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the server recomputes the total from its own price data and ignores the submitted price, so the charged total matches the baseline The distinguishing check is the charged total for the edited-price request versus the server-quoted baseline total for the same item If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **A business logic variant forges requests with unconventional input such as an unexpected currency or quantity unit, which the server processes under different rules than the intended ones.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the unconventional currency and unit values are rejected or converted correctly and the total matches the baseline after conversion, so the server normalizes the input The distinguishing check is the resulting total for the minor-unit request versus the baseline total for the same purchase in the primary currency If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **A business logic variant replays a single-use coupon or voucher across multiple orders, showing the server does not track consumption of the benefit.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the second application of the coupon is rejected and the second order is charged at full price, so consumption is tracked server-side The distinguishing check is the discounted total of the second order using the same coupon versus the total without any coupon If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
- **A business logic variant reaches an unanticipated application state, so repeating or reordering a request that the designers never considered causes the application to handle the state unsafely.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the replayed request is idempotent and returns the same state as the baseline, showing the state machine handles repetition safely.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>

## Chain Link

- **A workflow that grants a durable credit at an intermediate step without rollback, combined with a redemption endpoint that trusts the resulting balance, turns a repeatable start-then-abandon loop into realised financial loss.**  
  `high_confidence` · score 0.929 · disproved by: The credit is reserved rather than granted at the intermediate step and released on cancellation, or redemption recomputes entitlement from committed transactions, so the accumulated balance never becomes redeemable.
  sources: <https://cwe.mitre.org/data/definitions/841.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
- **A limit-overrun race on a single-use entitlement becomes realised financial loss only when the duplicated effect is quantified at settlement, so the chain runs from the check-then-act window to the amount actually over-issued.**  
  `high_confidence` · score 0.842 · disproved by: Refuted if a sequential baseline of the same requests already yields the duplicate effect, or if the read-back counter advanced by exactly one across the concurrent burst; without a parallel-versus-sequential differential and a quantified settlement over-issue, only a check-then-act code path has been shown, not financial impact.
  sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>

## False-positive rules

- **Hypothesis:** An order endpoint that echoes a client-supplied discount or total in the response body allows business-logic manipulation of the charge.
  - **Invalidated by:** The authoritative total is recomputed server-side at settlement from the stored price table; the echoed client figure is rendered for display and never read by the ledger, so the money charged was unaffected.
  - **Rule:** A client figure echoed back is not a business-logic flaw until you show it is the value that is charged, credited, or debited. Find the authoritative computation in the settlement or ledger path first; a reflection no downstream consumer trusts is a UI-integrity issue at most.

- **Hypothesis:** A checkout total that changes when the quantity changes means the price calculation is flawed
  - **Invalidated by:** the total was deterministic and out-of-domain quantities were rejected, so the change was the intended calculation and not a flaw
  - **Rule:** a changing total is not a finding until an out-of-domain value is shown to produce an incorrect total

- **Hypothesis:** Submitting a value outside the range a legitimate user would enter is a probe, not a finding, unless it changes a persisted outcome or reaches a code path the UI does not expose.
  - **Invalidated by:** The server normalises, clamps or type-coerces the out-of-range value to a semantically in-range value, and no persisted record, balance, or reached code path differs from the one produced by the corresponding legal input.
  - **Rule:** Submitting a value outside the range a legitimate user would enter is a probe, not a finding, unless it changes a persisted outcome or reaches a code path the UI does not expose.

- **Hypothesis:** Applying two coupons both returning 200 proves coupon stacking
  - **Invalidated by:** the persisted total applied only the best coupon and the second was recorded as rejected, so no stacking persisted
  - **Rule:** a 200 per coupon is not stacking; require the persisted order total to reflect both discounts before reporting

## Related classes (via chains)

- `race` Race Conditions / TOCTOU (3 chains)
