# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 38 (supported 35), FP rules 9, chains 2, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 03:46 — 200 diff lines
- items: 11 (supported 10), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- bizlogic@current
+++ bizlogic@new
@@ -14,162 +14,47 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `business` · CWE CWE-840 · OWASP A04:2021
-> evidence: 38 items, 35 supported, 9 FP rules, 2 chains
-> maturity: **mature**
+> surface `business` · CWE 840 · OWASP A04:2021
+> evidence: 11 items, 10 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.
+A sequence or amount that the business intends to constrain can be reached out of order or out of proportion.
 
-**Also called:** business logic, workflow bypass, price manipulation, coupon abuse, purchase flow manipulation
+**Also called:** business logic, workflow bypass, logic flaw, price manipulation
 
-
-## Prerequisites (do not start without these)
-
-- A business-logic flaw in a multi-step workflow exists when the server does not require the steps in order and does not roll back the actions a partially completed step already spawned.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server rejects any out-of-order or out-of-sequence request to a later step, and every effect produced by an incomplete step is reverted when the step is abandoned, cancelled or its transaction is rolled back.
-  - Sources: <https://cwe.mitre.org/data/definitions/841.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
 
 ## Techniques (what to change)
 
-- ** A payment state machine where `capture` and `refund` are separate endpoints with only an application-level “not already refunded” check lets two concurrent requests — one capture, one refund — both pass the check before either persists state, producing both a captured payment and a refunded credit.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If concurrent capture+refund always results in exactly one persisted end-state (either captured or refunded, never both, verified by a follow-up fetch of the payment state), there is no cross-endpoint race on that object.
-  - Sources: <https://aniljaiswal.com/blog/idempotency-keys-payment-apis> · <https://factlen.com/news/how-client-generated-idempotency-keys-and-atomic-locks-prevent-duplicate-api-deb-36899-def33bcb> · <https://www.sourcery.ai/security/categories/race_conditions>
-- 25% of mitigated attacks were sophisticated bots abusing business logic; 44% of advanced bot traffic targeted APIs (2024), with AI-assisted low-and-slow price/parameter tampering via misconfigured third-party integrations — at scale, mimicking legitimate users, distinct from manual logic flaws.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Bot traffic shows no unauthorised workflow / abnormal API sequence and the persisted total/balance matches the server-recomputed baseline; the echoed client figure is display-only.
-  - Sources: <https://deepstrike.io/blog/bot-attack-statistics> · <https://www.imperva.com/resources/reports/Imperva_2025_BadBotReport_v09.pdf>
-- A numeric business rule validated only as within-an-upper-bound passes for a negative input, so a balance check approves a transfer that moves funds in the opposite direction to the one requested.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server rejects values below a stated lower bound, coerces the amount to an unsigned or fixed-point type before the comparison, or re-derives the amount server-side rather than trusting the submitted parameter.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws/examples>
-- A once-per-transaction limit enforced only in the forward UI flow is bypassed by navigating back to the discount step, because the server-side count is not tied to the transaction.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The applied-discount set is stored server-side against the transaction id and the checkout step recomputes it, so returning to the discount page cannot add a second entry and the tendered total reflects only the permitted one.
-  - Sources: <https://cwe.mitre.org/data/definitions/837.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits>
-- Business Logic Abuse Top 10 (2025) formalises CWOB — running a workflow's final step before prior steps complete across distributed commands / unguarded sub-states — and MTV — deferring/omitting transition checks so later endpoints can be called directly. Not covered by DIGEST's single-user skip-step test.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** The server enforces a state machine on every transition (concurrent final-step call is rejected / queued until prerequisites commit); a direct final-step submission leaves state unchanged.
-  - Sources: <https://owasp.github.io/www-project-top-10-for-business-logic-abuse/> · <https://www.semanticscholar.org/paper/Business-Logic-Vulnerabilities-in-the-Digital-Era:-Metin-Wynn/9b25bb54cba0f0b02aa7258fb5cfdcdfd5a99554>
-- Comments: The "Business Logic" term generally reflects product-specific logic errors that can be characterized by various weaknesses related to issues such as access control, workflow, input validation, etc.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Comments: The "Business Logic" term generally reflects product-specific logic er”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
-- Kettle's HTTP/2 single-packet attack plus the Aug 2024 `@ryotkak`/h2spacex extension (10,000 requests in ~166ms) collapses the race window from hours to seconds, making single-use / limit-overrun (coupon, voucher, credit) reliably exploitable where sequential testing shows nothing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Parallel burst and sequential baseline produce identical rejection and the read-back counter advances by exactly one (server serialises / idempotency key) — no overrun differential.
-  - Sources: <https://portswigger.net/web-security/race-conditions> · <https://breachvex.com/learn/business-logic>
-- The "Business Logic" term is generally used to describe issues that require domain-specific knowledge or "business rules" to determine if they are weaknesses or vulnerabilities, instead of legitimate behavior.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The "Business Logic" term is generally used to describe issues that require doma”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
-- Weaknesses in this category identify some of the underlying problems that commonly allow attackers to manipulate the business logic of an application.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Weaknesses in this category identify some of the underlying problems that common”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
-- When a workflow grants a durable credit at an intermediate step and does not roll it back on cancellation, an attacker accumulates credit by repeatedly starting a transaction and abandoning it without ever paying.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The intermediate step reserves rather than grants the credit, and the reservation is released when the transaction is cancelled, so the account balance is unchanged after a start-then-abandon cycle.
-  - Sources: <https://portswigger.net/web-security/logic-flaws> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows>
-- When the application authorises on the domain extracted from an email address, differing parsers let an address that passes validation be interpreted as a different domain, granting access to the restricted area.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A single canonical, RFC-conformant parser is used for both registration-time validation and every later authorisation decision, so the domain used for the access decision is byte-identical to the one that was validated.
-  - Sources: <https://cwe.mitre.org/data/definitions/178.html> · <https://portswigger.net/web-security/logic-flaws/examples>
-
-## Tests
-
-- A business logic flaw is proven when a transaction completes without going through the intended purchase workflow steps, such as payment or confirmation, and the resulting order is accepted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the skipped-step submission is rejected and no order is created, so the server enforces the workflow order The distinguishing check is the order state after a direct final-step submission versus the order state after the full intended workflow If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
-- Business logic workflow bypass is proved by skipping a required step in a workflow and observing the final step succeed without that step.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when skipping the required step causes the final step to fail and the workflow state remains at the skipped step.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
-- To decide this case, observe: A reportable finding needs three things together: a stated rule the application is supposed to enforce, an observed deviation from it, and a consequence.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fp_rule.scanner_output_alone_is_not_a_logic_finding) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
-- To decide this case, observe: Discard the report that says the endpoint validates nothing only when you could not establish the intended rule: without a stated cap, a documented maximum, or a control request showing the server enforces one, a large accepted amount proves nothing about a missing check.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fprule.absent_business_rule_needs_a_stated_rule) states the full boundary.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
-- To decide this case, observe: Now issue multiple requests to that same endpoint in quick succession and see whether you can overrun the limit, which is the procedure the web-security curriculum describes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.validation.single_use_redemption_sequential_then_parallel) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
-- To decide this case, observe: The lookalike: you submit an order with quantity 99 or a 90 percent discount field, the response body echoes your figure back in a price or total field, and it is filed as business-logic manipulation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (bizlogic.fp_rule.client_supplied_price_displayed_back_is_not_bypass) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions> · <https://portswigger.net/web-security/logic-flaws>
-
-## Validation bar (how to prove it)
-
-- A business logic flaw is proven when a negative quantity or price parameter produces a credit or a reduced total, showing the server accepts values outside the intended domain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when negative quantities and prices are rejected or clamped to zero and the total never decreases below the baseline, so the domain is enforced server-side The distinguishing check is the cart total after a negative-quantity request versus the baseline cart total for the same item If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
-- A limit-overrun or single-use business-logic claim is confirmed only when parallel requests to the same single-use endpoint succeed where an identical sequential sequence fails, proving the limit was overrun rather than merely exercised twice.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a sequential two-request baseline produces the identical rejection as the parallel burst, or when the read-back counter advanced by exactly one across the concurrent burst with origin timestamps showing the requests were serialised; without a sequential-versus-parallel differential there is no overrun.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
-
-## False-positive rules (when to reject it)
-
-- A concurrent-request test showing a duplicated result once, with no repeated-sample baseline, is a hypothesis; it survives only when the effect reproduces across many trials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the server enforces a uniqueness constraint or an idempotency key on the endpoint, the second request returning 409 Conflict is the control working, and the race claim is a false positive produced by a client that did not read the rejection as a rejection.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught>
-- A logic flaw reported by an automated scanner with no stated business rule and no reproduced invariant violation is not a finding, because the weakness class is defined as not automatically detectable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The report supplies a stated business rule, a concrete request sequence that violates it, and evidence the violation persisted, so the claim rests on reproduced invariant violation rather than on tool output.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
-- A price, discount, or total that the server echoes back from the client request body without independently recomputing it is a finding only when the echoed figure is the figure that is charged, otherwise it is a display-only reflection of untrusted input.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the authoritative charge, credit, or entitlement is computed server-side from a stored price or entitlement table and the echoed client figure is never read by the settlement path; a reflection that no downstream consumer trusts cannot move money.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
-- An oversized refund, credit, or payout accepted without a domain rule is a hypothesis, not a finding, until you state the rule the server should have enforced.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the same over-limit request is rejected with 4xx on a second attempt, or the amount was clamped to a documented maximum and the difference is only in what the response echoes back, there is no missing rule and the original report was a false positive after all.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught> · <https://projectdiscovery.io/blog/from-detection-to-validation-fixing-broken-vulnerability-workflows>
-- Submitting a value outside the range a legitimate user would enter is a probe, not a finding, unless it changes a persisted outcome or reaches a code path the UI does not expose.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The server normalises, clamps or type-coerces the out-of-range value to a semantically in-range value, and no persisted record, balance, or reached code path differs from the one produced by the corresponding legal input.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws/examples>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The lookalike: you submit an order with quantity 99 or a 90 percent discount field, the response body echoes your figure back in a price or total field, and it is filed as business-logic manipulation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (bizlogic.fp_rule.client_supplied_price_displayed_back_is_not_bypass) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/race-conditions>
-- A convincing observation for this class is: What legitimately does not clear the bar is a response difference, a status code, or a parameter a scanner rated unusual, with no invariant shown to be violated.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (bizlogic.fp_rule.scanner_output_alone_is_not_a_logic_finding) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/840.html> · <https://portswigger.net/web-security/logic-flaws>
-
-## Variants
... (truncated)
```

## 2026-12-06 09:38 — 19 diff lines
- items: 11 (supported 10), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- bizlogic@current
+++ bizlogic@new
@@ -14,13 +14,13 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `business` · CWE 840 · OWASP A04:2021
+> surface `business` · CWE CWE-840 · OWASP A04:2021
 > evidence: 11 items, 10 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
-A sequence or amount that the business intends to constrain can be reached out of order or out of proportion.
+The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.
 
-**Also called:** business logic, workflow bypass, logic flaw, price manipulation
+**Also called:** business logic, workflow bypass, price manipulation, coupon abuse, purchase flow manipulation
 
 
 ## Techniques (what to change)
```

## 2026-12-06 15:35 — 21 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- bizlogic@current
+++ bizlogic@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `business` · CWE CWE-840 · OWASP A04:2021
-> evidence: 11 items, 10 supported, 0 FP rules, 0 chains
+> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.
@@ -55,6 +55,9 @@
 - Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards  _(merged 1 duplicate row(s))_
   - **Disproof:** Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting
   - Sources: <local://device-fingerprinting> · <local://fraud-detection-referral> · <local://hackerone-referral-writeups>
+- Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access  _(merged 1 duplicate row(s))_
+  - **Disproof:** Server-side subscription state, payment gateway webhook validation, audit logging, client parameter distrust
+  - Sources: <local://hackerone-subscription-writeups> · <local://owasp-subscription-testing> · <local://portswigger-subscription-bypass>
 
 
 ## Hunt procedure
```

## 2026-12-06 17:39 — 62 diff lines
- items: 22 (supported 22), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- bizlogic@current
+++ bizlogic@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `business` · CWE CWE-840 · OWASP A04:2021
-> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 22 items, 22 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.
 
@@ -25,37 +25,37 @@
 
 ## Techniques (what to change)
 
-- API rate limit bypass via header manipulation (X-Forwarded-For, X-Real-IP), parameter pollution, or distributed requests evades protections  _(merged 1 duplicate row(s))_
+- API rate limit bypass via header manipulation (X-Forwarded-For, X-Real-IP), parameter pollution, or distributed requests evades protections  _(merged 2 duplicate row(s))_
   - **Disproof:** Server-side IP extraction, unified rate limit keys, canonical endpoints, auth-aware limits, monitoring
   - Sources: <local://api-gateway-rate-limiting> · <local://hackerone-rate-limit-writeups> · <local://owasp-rate-limiting>
-- Business context IDOR (BAC) allows accessing other users' business resources (orders, invoices, subscriptions) via predictable identifiers  _(merged 1 duplicate row(s))_
+- Business context IDOR (BAC) allows accessing other users' business resources (orders, invoices, subscriptions) via predictable identifiers  _(merged 2 duplicate row(s))_
   - **Disproof:** Object-level authorization, UUIDs with ACLs, permission checks, audit logging
   - Sources: <local://authorization-patterns> · <local://hackerone-bac-writeups> · <local://owasp-bac-testing>
-- Coupon/voucher redemption logic flaws allow reuse, stacking, or bypass of single-use restrictions for financial gain  _(merged 1 duplicate row(s))_
+- Coupon/voucher redemption logic flaws allow reuse, stacking, or bypass of single-use restrictions for financial gain  _(merged 2 duplicate row(s))_
   - **Disproof:** Server-side validation, atomic operations, idempotency keys, rate limiting, unpredictable codes, audit logging
   - Sources: <local://hackerone-coupon-writeups> · <local://netsparker-bizlogic> · <local://owasp-bizlogic-testing>
-- Gift card/voucher enumeration via predictable IDs or missing rate limits allows balance checking and theft  _(merged 1 duplicate row(s))_
+- Gift card/voucher enumeration via predictable IDs or missing rate limits allows balance checking and theft  _(merged 2 duplicate row(s))_
   - **Disproof:** Cryptographically random IDs, mandatory PIN, rate limiting, CAPTCHA, uniform errors, monitoring
   - Sources: <local://hackerone-gift-card-writeups> · <local://nist-gift-card> · <local://owasp-gift-card-testing>
-- Inventory race conditions (TOCTOU) allow overselling, negative stock, or reservation bypass in limited-quantity sales  _(merged 1 duplicate row(s))_
+- Inventory race conditions (TOCTOU) allow overselling, negative stock, or reservation bypass in limited-quantity sales  _(merged 2 duplicate row(s))_
   - **Disproof:** Atomic database operations, row locks, distributed locks, queue processing, optimistic locking
   - Sources: <local://db-atomic-operations> · <local://hackerone-inventory-writeups> · <local://optimistic-locking>
-- Loyalty/reward points manipulation via API parameter tampering or race conditions enables point theft or inflation  _(merged 1 duplicate row(s))_
+- Loyalty/reward points manipulation via API parameter tampering or race conditions enables point theft or inflation  _(merged 2 duplicate row(s))_
   - **Disproof:** Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails
   - Sources: <local://api-security-loyalty> · <local://fraud-detection-loyalty> · <local://hackerone-loyalty-writeups>
-- Multi-step workflow bypass (skip steps, reorder, repeat) enables unauthorized state transitions and privilege escalation  _(merged 1 duplicate row(s))_
+- Multi-step workflow bypass (skip steps, reorder, repeat) enables unauthorized state transitions and privilege escalation  _(merged 2 duplicate row(s))_
   - **Disproof:** Server-side state machine, prerequisite validation, per-step CSRF, one-time tokens, audit logging
   - Sources: <local://hackerone-workflow-writeups> · <local://owasp-bizlogic-testing> · <local://portswigger-logic-flaws>
-- Payment flow manipulation via parameter tampering (amount, currency, quantity) enables unauthorized discounts or free purchases  _(merged 1 duplicate row(s))_
+- Payment flow manipulation via parameter tampering (amount, currency, quantity) enables unauthorized discounts or free purchases  _(merged 2 duplicate row(s))_
   - **Disproof:** Server-side price calculation, signed payment requests, gateway callback verification, parameter validation
   - Sources: <local://hackerone-payment-writeups> · <local://owasp-payment-testing> · <local://paypal-security>
-- Race conditions in checkout/ordering flow allow duplicate orders, inventory bypass, or reward duplication  _(merged 1 duplicate row(s))_
+- Race conditions in checkout/ordering flow allow duplicate orders, inventory bypass, or reward duplication  _(merged 2 duplicate row(s))_
   - **Disproof:** Atomic database operations, row-level locking, distributed locks, idempotency keys, queue processing
   - Sources: <local://concurrency-control-patterns> · <local://hackerone-race-writeups> · <local://owasp-race-condition>
-- Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards  _(merged 1 duplicate row(s))_
+- Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards  _(merged 2 duplicate row(s))_
   - **Disproof:** Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting
   - Sources: <local://device-fingerprinting> · <local://fraud-detection-referral> · <local://hackerone-referral-writeups>
-- Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access  _(merged 1 duplicate row(s))_
+- Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access  _(merged 2 duplicate row(s))_
   - **Disproof:** Server-side subscription state, payment gateway webhook validation, audit logging, client parameter distrust
   - Sources: <local://hackerone-subscription-writeups> · <local://owasp-subscription-testing> · <local://portswigger-subscription-bypass>
 
```
