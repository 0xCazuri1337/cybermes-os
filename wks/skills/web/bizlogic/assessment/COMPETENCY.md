# Methodology — Business Logic Flaws

> Derived from 22 verified items. Regenerate with `python -m wks.methodgen --class bizlogic --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.

**References.** CWE-840 · A04:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Payment flow manipulation via parameter tampering (amount, currency, quantity) enables unauthorized discounts or free purchases**

Payment manipulation attacks: (1) Amount tampering - modify price/quantity in client-side form or API request, (2) Currency confusion - exploit exchange rate rounding or unsupported currencies, (3) Hidden parameter manipulation - discount codes, gift cards, loyalty points in hidden fields, (4) Payment gateway callback tampering - modify success/failure response, (5) Negative quantity/price - exploit lack of validation for negative values, (6) Trial/upgrade bypass - manipulate subscription state parameters. Attack: (1) Proxy checkout flow, (2) Identify client-trusted parameters, (3) Modify amount/currency/quantity to attacker-controlled values, (4) Complete purchase at reduced/zero cost. Tools: Burp Suite, Tamper DevTools, custom scripts. Detection: Order amount mismatch with product catalog, unusual currency combinations. Mitigation: Server-side price calculation, never trust client-submitted amounts, validate all parameters, use signed payment requests, verify gateway callbacks.

- *Disproof:* Server-side price calculation, signed payment requests, gateway callback verification, parameter validation
- *Evidence:* high_confidence — [hackerone-payment-writeups](local://hackerone-payment-writeups); [owasp-payment-testing](local://owasp-payment-testing); [paypal-security](local://paypal-security)

**Payment flow manipulation via parameter tampering (amount, currency, quantity) enables unauthorized discounts or free purchases**

Payment manipulation attacks: (1) Amount tampering - modify price/quantity in client-side form or API request, (2) Currency confusion - exploit exchange rate rounding or unsupported currencies, (3) Hidden parameter manipulation - discount codes, gift cards, loyalty points in hidden fields, (4) Payment gateway callback tampering - modify success/failure response, (5) Negative quantity/price - exploit lack of validation for negative values, (6) Trial/upgrade bypass - manipulate subscription state parameters. Attack: (1) Proxy checkout flow, (2) Identify client-trusted parameters, (3) Modify amount/currency/quantity to attacker-controlled values, (4) Complete purchase at reduced/zero cost. Tools: Burp Suite, Tamper DevTools, custom scripts. Detection: Order amount mismatch with product catalog, unusual currency combinations. Mitigation: Server-side price calculation, never trust client-submitted amounts, validate all parameters, use signed payment requests, verify gateway callbacks.

- *Disproof:* Server-side price calculation, signed payment requests, gateway callback verification, parameter validation
- *Evidence:* high_confidence — [hackerone-payment-writeups](local://hackerone-payment-writeups); [owasp-payment-testing](local://owasp-payment-testing); [paypal-security](local://paypal-security)

**Coupon/voucher redemption logic flaws allow reuse, stacking, or bypass of single-use restrictions for financial gain**

Coupon redemption logic flaws: (1) Missing server-side validation of coupon state (used/unused), (2) Race conditions in concurrent redemption allowing multiple uses, (3) Client-side only validation bypassable via proxy, (4) Coupon codes predictable/sequential enabling enumeration, (5) Stacking multiple coupons beyond intended limit, (6) Referral/loyalty point manipulation via API parameter tampering. Attack: (1) Intercept redemption request, (2) Replay/modify parameters (coupon_id, user_id, amount), (3) Exploit race condition with parallel requests, (4) Enumerate valid coupons via sequential IDs. Tools: Burp Suite Intruder (race), Turbo Intruder, custom scripts. Detection: Duplicate coupon redemptions in logs, unusual redemption velocity. Mitigation: Server-side state validation, atomic database operations, idempotency keys, rate limiting, unpredictable coupon codes, audit logging.

- *Disproof:* Server-side validation, atomic operations, idempotency keys, rate limiting, unpredictable codes, audit logging
- *Evidence:* high_confidence — [hackerone-coupon-writeups](local://hackerone-coupon-writeups); [netsparker-bizlogic](local://netsparker-bizlogic); [owasp-bizlogic-testing](local://owasp-bizlogic-testing)

**Coupon/voucher redemption logic flaws allow reuse, stacking, or bypass of single-use restrictions for financial gain**

Coupon redemption logic flaws: (1) Missing server-side validation of coupon state (used/unused), (2) Race conditions in concurrent redemption allowing multiple uses, (3) Client-side only validation bypassable via proxy, (4) Coupon codes predictable/sequential enabling enumeration, (5) Stacking multiple coupons beyond intended limit, (6) Referral/loyalty point manipulation via API parameter tampering. Attack: (1) Intercept redemption request, (2) Replay/modify parameters (coupon_id, user_id, amount), (3) Exploit race condition with parallel requests, (4) Enumerate valid coupons via sequential IDs. Tools: Burp Suite Intruder (race), Turbo Intruder, custom scripts. Detection: Duplicate coupon redemptions in logs, unusual redemption velocity. Mitigation: Server-side state validation, atomic database operations, idempotency keys, rate limiting, unpredictable coupon codes, audit logging.

- *Disproof:* Server-side validation, atomic operations, idempotency keys, rate limiting, unpredictable codes, audit logging
- *Evidence:* high_confidence — [hackerone-coupon-writeups](local://hackerone-coupon-writeups); [netsparker-bizlogic](local://netsparker-bizlogic); [owasp-bizlogic-testing](local://owasp-bizlogic-testing)

**Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access**

Subscription bypass attacks: (1) Plan ID manipulation - change plan_id to premium in upgrade request, (2) Trial extension - modify trial_end date or reset trial_used flag, (3) Status tampering - set status=active/trial in client-controlled field, (4) Payment skip - manipulate payment_gateway_response to success, (5) Coupon abuse - apply expired/invalid coupons via parameter replay, (6) Downgrade prevention bypass - cancel downgrade request. Attack: Proxy subscription management flow, identify client-trusted parameters, modify to premium values. Tools: Burp Suite, custom scripts. Detection: Subscription status mismatch with payment records, trial anomalies. Mitigation: Server-side subscription state, validate all changes via payment gateway webhook, never trust client-submitted plan/status, audit subscription changes.

- *Disproof:* Server-side subscription state, payment gateway webhook validation, audit logging, client parameter distrust
- *Evidence:* high_confidence — [hackerone-subscription-writeups](local://hackerone-subscription-writeups); [owasp-subscription-testing](local://owasp-subscription-testing); [portswigger-subscription-bypass](local://portswigger-subscription-bypass)

**Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access**

Subscription bypass attacks: (1) Plan ID manipulation - change plan_id to premium in upgrade request, (2) Trial extension - modify trial_end date or reset trial_used flag, (3) Status tampering - set status=active/trial in client-controlled field, (4) Payment skip - manipulate payment_gateway_response to success, (5) Coupon abuse - apply expired/invalid coupons via parameter replay, (6) Downgrade prevention bypass - cancel downgrade request. Attack: Proxy subscription management flow, identify client-trusted parameters, modify to premium values. Tools: Burp Suite, custom scripts. Detection: Subscription status mismatch with payment records, trial anomalies. Mitigation: Server-side subscription state, validate all changes via payment gateway webhook, never trust client-submitted plan/status, audit subscription changes.

- *Disproof:* Server-side subscription state, payment gateway webhook validation, audit logging, client parameter distrust
- *Evidence:* high_confidence — [hackerone-subscription-writeups](local://hackerone-subscription-writeups); [owasp-subscription-testing](local://owasp-subscription-testing); [portswigger-subscription-bypass](local://portswigger-subscription-bypass)

**Gift card/voucher enumeration via predictable IDs or missing rate limits allows balance checking and theft**

Gift card enumeration: (1) Sequential/predictable IDs (numeric, short alphanumeric), (2) No rate limiting on balance check endpoint, (3) Balance check requires only card number (no PIN), (4) Information disclosure in error messages (valid vs invalid format), (5) Bulk check API endpoints. Attack: (1) Identify balance check endpoint, (2) Enumerate valid card numbers via sequential/brute force, (3) Check balances, (4) Use valid cards for purchases. Tools: Burp Intruder, custom enumeration scripts, gift card checkers. Detection: High volume balance check requests, sequential IP patterns. Mitigation: Unpredictable card IDs (cryptographically random), mandatory PIN, rate limiting, CAPTCHA, uniform error messages, monitoring.

- *Disproof:* Cryptographically random IDs, mandatory PIN, rate limiting, CAPTCHA, uniform errors, monitoring
- *Evidence:* high_confidence — [hackerone-gift-card-writeups](local://hackerone-gift-card-writeups); [nist-gift-card](local://nist-gift-card); [owasp-gift-card-testing](local://owasp-gift-card-testing)

**Business context IDOR (BAC) allows accessing other users' business resources (orders, invoices, subscriptions) via predictable identifiers**

Business context IDOR (Broken Access Control in business logic): (1) Order/invoice enumeration - sequential numeric IDs (/api/orders/12345), (2) Subscription access - modify subscription_id in API calls, (3) Team/workspace access - manipulate team_id/workspace_id, (4) Document/report access - predictable document IDs, (5) Admin panel - access other org data via org_id parameter. Unlike classic IDOR, these are business-object level with financial/privacy impact. Attack: (1) Identify business object endpoints, (2) Test sequential/UUID enumeration, (3) Cross-user access via parameter tampering. Tools: Burp Suite (Autorize, AuthMatrix), custom enumeration scripts. Detection: Cross-user access logs, sequential access patterns. Mitigation: Authorization checks per business object, UUIDs with ACLs, object-level permissions, audit logging.

- *Disproof:* Object-level authorization, UUIDs with ACLs, permission checks, audit logging
- *Evidence:* high_confidence — [authorization-patterns](local://authorization-patterns); [hackerone-bac-writeups](local://hackerone-bac-writeups); [owasp-bac-testing](local://owasp-bac-testing)

**Inventory race conditions (TOCTOU) allow overselling, negative stock, or reservation bypass in limited-quantity sales**

Inventory race conditions: (1) Check stock -> reserve/decrement (non-atomic), (2) Concurrent 'add to cart' exceeds available quantity, (3) Flash sale: check eligibility -> purchase (parallel bypass), (4) Reservation timeout: hold item -> complete payment (race with expiry), (5) Bundle/kits: check component availability -> assemble (partial fulfillment). Attack: Send high-concurrency requests to purchase/reserve endpoint. Tools: Turbo Intruder, locust, custom Go/Python scripts. Detection: Negative inventory, orders exceeding stock, reservation conflicts. Mitigation: Atomic decrement (UPDATE ... SET qty=qty-1 WHERE qty>0), database row locks, Redis distributed locks, queue-based ordering, optimistic locking with version columns.

- *Disproof:* Atomic database operations, row locks, distributed locks, queue processing, optimistic locking
- *Evidence:* high_confidence — [db-atomic-operations](local://db-atomic-operations); [hackerone-inventory-writeups](local://hackerone-inventory-writeups); [optimistic-locking](local://optimistic-locking)

**Race conditions in checkout/ordering flow allow duplicate orders, inventory bypass, or reward duplication**

Checkout race conditions: (1) Inventory check-then-act: check stock -> place order (TOCTOU), (2) Loyalty points: check balance -> deduct -> award (parallel exploitation), (3) Gift card: check balance -> redeem (concurrent use), (4) Referral bonus: check referred count -> award (duplicate awards), (5) Limited-time offers: check eligibility -> claim (bypass limits). Attack: Send parallel requests (10-100+) to vulnerable endpoint using Turbo Intruder or custom script. Tools: Turbo Intruder (Burp), race-condition-exploit scripts, custom Python/Go. Detection: Duplicate order IDs, inventory negative, reward balance anomalies. Mitigation: Database transactions with row locking, atomic operations, Redis distributed locks, idempotency keys, queue-based processing.

- *Disproof:* Atomic database operations, row-level locking, distributed locks, idempotency keys, queue processing
- *Evidence:* high_confidence — [concurrency-control-patterns](local://concurrency-control-patterns); [hackerone-race-writeups](local://hackerone-race-writeups); [owasp-race-condition](local://owasp-race-condition)

**Gift card/voucher enumeration via predictable IDs or missing rate limits allows balance checking and theft**

Gift card enumeration: (1) Sequential/predictable IDs (numeric, short alphanumeric), (2) No rate limiting on balance check endpoint, (3) Balance check requires only card number (no PIN), (4) Information disclosure in error messages (valid vs invalid format), (5) Bulk check API endpoints. Attack: (1) Identify balance check endpoint, (2) Enumerate valid card numbers via sequential/brute force, (3) Check balances, (4) Use valid cards for purchases. Tools: Burp Intruder, custom enumeration scripts, gift card checkers. Detection: High volume balance check requests, sequential IP patterns. Mitigation: Unpredictable card IDs (cryptographically random), mandatory PIN, rate limiting, CAPTCHA, uniform error messages, monitoring.

- *Disproof:* Cryptographically random IDs, mandatory PIN, rate limiting, CAPTCHA, uniform errors, monitoring
- *Evidence:* high_confidence — [hackerone-gift-card-writeups](local://hackerone-gift-card-writeups); [nist-gift-card](local://nist-gift-card); [owasp-gift-card-testing](local://owasp-gift-card-testing)

**Business context IDOR (BAC) allows accessing other users' business resources (orders, invoices, subscriptions) via predictable identifiers**

Business context IDOR (Broken Access Control in business logic): (1) Order/invoice enumeration - sequential numeric IDs (/api/orders/12345), (2) Subscription access - modify subscription_id in API calls, (3) Team/workspace access - manipulate team_id/workspace_id, (4) Document/report access - predictable document IDs, (5) Admin panel - access other org data via org_id parameter. Unlike classic IDOR, these are business-object level with financial/privacy impact. Attack: (1) Identify business object endpoints, (2) Test sequential/UUID enumeration, (3) Cross-user access via parameter tampering. Tools: Burp Suite (Autorize, AuthMatrix), custom enumeration scripts. Detection: Cross-user access logs, sequential access patterns. Mitigation: Authorization checks per business object, UUIDs with ACLs, object-level permissions, audit logging.

- *Disproof:* Object-level authorization, UUIDs with ACLs, permission checks, audit logging
- *Evidence:* high_confidence — [authorization-patterns](local://authorization-patterns); [hackerone-bac-writeups](local://hackerone-bac-writeups); [owasp-bac-testing](local://owasp-bac-testing)

**Inventory race conditions (TOCTOU) allow overselling, negative stock, or reservation bypass in limited-quantity sales**

Inventory race conditions: (1) Check stock -> reserve/decrement (non-atomic), (2) Concurrent 'add to cart' exceeds available quantity, (3) Flash sale: check eligibility -> purchase (parallel bypass), (4) Reservation timeout: hold item -> complete payment (race with expiry), (5) Bundle/kits: check component availability -> assemble (partial fulfillment). Attack: Send high-concurrency requests to purchase/reserve endpoint. Tools: Turbo Intruder, locust, custom Go/Python scripts. Detection: Negative inventory, orders exceeding stock, reservation conflicts. Mitigation: Atomic decrement (UPDATE ... SET qty=qty-1 WHERE qty>0), database row locks, Redis distributed locks, queue-based ordering, optimistic locking with version columns.

- *Disproof:* Atomic database operations, row locks, distributed locks, queue processing, optimistic locking
- *Evidence:* high_confidence — [db-atomic-operations](local://db-atomic-operations); [hackerone-inventory-writeups](local://hackerone-inventory-writeups); [optimistic-locking](local://optimistic-locking)

**Race conditions in checkout/ordering flow allow duplicate orders, inventory bypass, or reward duplication**

Checkout race conditions: (1) Inventory check-then-act: check stock -> place order (TOCTOU), (2) Loyalty points: check balance -> deduct -> award (parallel exploitation), (3) Gift card: check balance -> redeem (concurrent use), (4) Referral bonus: check referred count -> award (duplicate awards), (5) Limited-time offers: check eligibility -> claim (bypass limits). Attack: Send parallel requests (10-100+) to vulnerable endpoint using Turbo Intruder or custom script. Tools: Turbo Intruder (Burp), race-condition-exploit scripts, custom Python/Go. Detection: Duplicate order IDs, inventory negative, reward balance anomalies. Mitigation: Database transactions with row locking, atomic operations, Redis distributed locks, idempotency keys, queue-based processing.

- *Disproof:* Atomic database operations, row-level locking, distributed locks, idempotency keys, queue processing
- *Evidence:* high_confidence — [concurrency-control-patterns](local://concurrency-control-patterns); [hackerone-race-writeups](local://hackerone-race-writeups); [owasp-race-condition](local://owasp-race-condition)

**API rate limit bypass via header manipulation (X-Forwarded-For, X-Real-IP), parameter pollution, or distributed requests evades protections**

Rate limit bypass techniques: (1) Header spoofing - X-Forwarded-For, X-Real-IP, Client-IP rotation, (2) Parameter pollution - duplicate parameters (api_key=key1&api_key=key2), (3) Endpoint variation - /api/v1/, /api/v2/, /v1/, /v2/ for same resource, (4) HTTP method variation - GET vs POST vs HEAD for same endpoint, (5) Distributed requests - proxy/VPN rotation, cloud functions, (6) Authentication bypass - use session vs API key vs JWT interchangeably. Attack: Identify rate-limited endpoint, test bypass vectors, automate. Tools: Burp Suite (param miner, header manipulation), custom rotation scripts. Detection: Unusual header patterns, parameter anomalies, distributed IP patterns. Mitigation: Server-side IP extraction (not headers), unified rate limit keys, consistent endpoint canonicalization, authentication-aware limits.

- *Disproof:* Server-side IP extraction, unified rate limit keys, canonical endpoints, auth-aware limits, monitoring
- *Evidence:* high_confidence — [api-gateway-rate-limiting](local://api-gateway-rate-limiting); [hackerone-rate-limit-writeups](local://hackerone-rate-limit-writeups); [owasp-rate-limiting](local://owasp-rate-limiting)

**API rate limit bypass via header manipulation (X-Forwarded-For, X-Real-IP), parameter pollution, or distributed requests evades protections**

Rate limit bypass techniques: (1) Header spoofing - X-Forwarded-For, X-Real-IP, Client-IP rotation, (2) Parameter pollution - duplicate parameters (api_key=key1&api_key=key2), (3) Endpoint variation - /api/v1/, /api/v2/, /v1/, /v2/ for same resource, (4) HTTP method variation - GET vs POST vs HEAD for same endpoint, (5) Distributed requests - proxy/VPN rotation, cloud functions, (6) Authentication bypass - use session vs API key vs JWT interchangeably. Attack: Identify rate-limited endpoint, test bypass vectors, automate. Tools: Burp Suite (param miner, header manipulation), custom rotation scripts. Detection: Unusual header patterns, parameter anomalies, distributed IP patterns. Mitigation: Server-side IP extraction (not headers), unified rate limit keys, consistent endpoint canonicalization, authentication-aware limits.

- *Disproof:* Server-side IP extraction, unified rate limit keys, canonical endpoints, auth-aware limits, monitoring
- *Evidence:* high_confidence — [api-gateway-rate-limiting](local://api-gateway-rate-limiting); [hackerone-rate-limit-writeups](local://hackerone-rate-limit-writeups); [owasp-rate-limiting](local://owasp-rate-limiting)

**Loyalty/reward points manipulation via API parameter tampering or race conditions enables point theft or inflation**

Loyalty points attacks: (1) Points transfer - manipulate from/to user IDs in transfer API, (2) Points purchase - modify points amount/cost ratio, (3) Referral bonus - automate referral creation for bonus points, (4) Review/reward - submit fake reviews for points, (5) Race condition - concurrent redemption/spending beyond balance, (6) Points expiry - manipulate expiry dates. Attack: (1) Identify loyalty API endpoints, (2) Test parameter validation (negative amounts, other user IDs), (3) Exploit race conditions in spend/transfer, (4) Automate referral/account creation. Tools: Burp Suite, custom automation scripts. Detection: Unusual points velocity, negative balances, referral spikes. Mitigation: Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails.

- *Disproof:* Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails
- *Evidence:* high_confidence — [api-security-loyalty](local://api-security-loyalty); [fraud-detection-loyalty](local://fraud-detection-loyalty); [hackerone-loyalty-writeups](local://hackerone-loyalty-writeups)

**Loyalty/reward points manipulation via API parameter tampering or race conditions enables point theft or inflation**

Loyalty points attacks: (1) Points transfer - manipulate from/to user IDs in transfer API, (2) Points purchase - modify points amount/cost ratio, (3) Referral bonus - automate referral creation for bonus points, (4) Review/reward - submit fake reviews for points, (5) Race condition - concurrent redemption/spending beyond balance, (6) Points expiry - manipulate expiry dates. Attack: (1) Identify loyalty API endpoints, (2) Test parameter validation (negative amounts, other user IDs), (3) Exploit race conditions in spend/transfer, (4) Automate referral/account creation. Tools: Burp Suite, custom automation scripts. Detection: Unusual points velocity, negative balances, referral spikes. Mitigation: Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails.

- *Disproof:* Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails
- *Evidence:* high_confidence — [api-security-loyalty](local://api-security-loyalty); [fraud-detection-loyalty](local://fraud-detection-loyalty); [hackerone-loyalty-writeups](local://hackerone-loyalty-writeups)

**Multi-step workflow bypass (skip steps, reorder, repeat) enables unauthorized state transitions and privilege escalation**

Workflow bypass attacks: (1) Step skipping - directly access step N without completing steps 1..N-1, (2) Step reordering - complete steps out of sequence, (3) Step repetition - repeat reward-granting step, (4) State parameter tampering - modify workflow state in hidden field/cookie, (5) Back-button bypass - use browser back to resubmit completed step. Target workflows: Account registration (skip email verification), Password reset (skip token validation), Checkout (skip payment), Onboarding (skip KYC), Multi-factor enrollment (skip second factor). Tools: Burp Suite (repeater, sequencer), custom navigation scripts. Detection: Workflow state anomalies, skipped step logs. Mitigation: Server-side workflow state machine, validate prerequisites per step, CSRF tokens per step, one-time tokens for critical steps.

- *Disproof:* Server-side state machine, prerequisite validation, per-step CSRF, one-time tokens, audit logging
- *Evidence:* high_confidence — [hackerone-workflow-writeups](local://hackerone-workflow-writeups); [owasp-bizlogic-testing](local://owasp-bizlogic-testing); [portswigger-logic-flaws](local://portswigger-logic-flaws)

**Multi-step workflow bypass (skip steps, reorder, repeat) enables unauthorized state transitions and privilege escalation**

Workflow bypass attacks: (1) Step skipping - directly access step N without completing steps 1..N-1, (2) Step reordering - complete steps out of sequence, (3) Step repetition - repeat reward-granting step, (4) State parameter tampering - modify workflow state in hidden field/cookie, (5) Back-button bypass - use browser back to resubmit completed step. Target workflows: Account registration (skip email verification), Password reset (skip token validation), Checkout (skip payment), Onboarding (skip KYC), Multi-factor enrollment (skip second factor). Tools: Burp Suite (repeater, sequencer), custom navigation scripts. Detection: Workflow state anomalies, skipped step logs. Mitigation: Server-side workflow state machine, validate prerequisites per step, CSRF tokens per step, one-time tokens for critical steps.

- *Disproof:* Server-side state machine, prerequisite validation, per-step CSRF, one-time tokens, audit logging
- *Evidence:* high_confidence — [hackerone-workflow-writeups](local://hackerone-workflow-writeups); [owasp-bizlogic-testing](local://owasp-bizlogic-testing); [portswigger-logic-flaws](local://portswigger-logic-flaws)

**Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards**

Referral abuse techniques: (1) Self-referral - create accounts referring each other via disposable emails, (2) Automated account creation - scripts/bots creating referred accounts, (3) Reward manipulation - modify referrer_id in signup API, (4) Referral loop - A refers B, B refers A (circular), (5) Fake conversion - mark referred user as converted without real activity. Attack: (1) Identify referral signup flow, (2) Automate account creation with unique emails, (3) Chain referrals for compounding rewards. Tools: Custom automation (Selenium, Playwright, Puppeteer), disposable email APIs. Detection: Referral graph anomalies (clusters, cycles), velocity spikes, disposable email domains. Mitigation: Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting.

- *Disproof:* Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting
- *Evidence:* high_confidence — [device-fingerprinting](local://device-fingerprinting); [fraud-detection-referral](local://fraud-detection-referral); [hackerone-referral-writeups](local://hackerone-referral-writeups)

**Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards**

Referral abuse techniques: (1) Self-referral - create accounts referring each other via disposable emails, (2) Automated account creation - scripts/bots creating referred accounts, (3) Reward manipulation - modify referrer_id in signup API, (4) Referral loop - A refers B, B refers A (circular), (5) Fake conversion - mark referred user as converted without real activity. Attack: (1) Identify referral signup flow, (2) Automate account creation with unique emails, (3) Chain referrals for compounding rewards. Tools: Custom automation (Selenium, Playwright, Puppeteer), disposable email APIs. Detection: Referral graph anomalies (clusters, cycles), velocity spikes, disposable email domains. Mitigation: Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting.

- *Disproof:* Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting
- *Evidence:* high_confidence — [device-fingerprinting](local://device-fingerprinting); [fraud-detection-referral](local://fraud-detection-referral); [hackerone-referral-writeups](local://hackerone-referral-writeups)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
