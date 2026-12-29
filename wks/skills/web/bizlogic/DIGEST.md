<!-- GENERATED from db/wks.db — do not edit -->
# Business Logic Flaws

> surface: `business` · CWE: CWE-840 · OWASP: A04:2021
> maturity: **researching** — 22 items, 22 supported, 0 FP rules, 0 chains

The application performs each step correctly in isolation but enforces no invariant across the sequence, so the sequence itself is the attack.

**Aliases:** business logic, workflow bypass, price manipulation, coupon abuse, purchase flow manipulation

## Technique

- **Payment flow manipulation via parameter tampering (amount, currency, quantity) enables unauthorized discounts or free purchases**  
  `high_confidence` · score 0.945 · disproved by: Server-side price calculation, signed payment requests, gateway callback verification, parameter validation
  sources: <local://hackerone-payment-writeups> · <local://owasp-payment-testing> · <local://paypal-security> · <local://portswigger-payment-manipulation> · <local://stripe-security>
- **Payment flow manipulation via parameter tampering (amount, currency, quantity) enables unauthorized discounts or free purchases**  
  `high_confidence` · score 0.945 · disproved by: Server-side price calculation, signed payment requests, gateway callback verification, parameter validation
  sources: <local://hackerone-payment-writeups> · <local://owasp-payment-testing> · <local://paypal-security> · <local://portswigger-payment-manipulation> · <local://stripe-security>
- **Coupon/voucher redemption logic flaws allow reuse, stacking, or bypass of single-use restrictions for financial gain**  
  `high_confidence` · score 0.9175 · disproved by: Server-side validation, atomic operations, idempotency keys, rate limiting, unpredictable codes, audit logging
  sources: <local://hackerone-coupon-writeups> · <local://netsparker-bizlogic> · <local://owasp-bizlogic-testing> · <local://portswigger-bizlogic> · <local://portswigger-race-conditions>
- **Coupon/voucher redemption logic flaws allow reuse, stacking, or bypass of single-use restrictions for financial gain**  
  `high_confidence` · score 0.9175 · disproved by: Server-side validation, atomic operations, idempotency keys, rate limiting, unpredictable codes, audit logging
  sources: <local://hackerone-coupon-writeups> · <local://netsparker-bizlogic> · <local://owasp-bizlogic-testing> · <local://portswigger-bizlogic> · <local://portswigger-race-conditions>
- **Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access**  
  `high_confidence` · score 0.909 · disproved by: Server-side subscription state, payment gateway webhook validation, audit logging, client parameter distrust
  sources: <local://hackerone-subscription-writeups> · <local://owasp-subscription-testing> · <local://portswigger-subscription-bypass> · <local://recurly-security> · <local://stripe-subscription-security>
- **Subscription/trial bypass via parameter manipulation (plan_id, trial_end, status) enables free premium access**  
  `high_confidence` · score 0.909 · disproved by: Server-side subscription state, payment gateway webhook validation, audit logging, client parameter distrust
  sources: <local://hackerone-subscription-writeups> · <local://owasp-subscription-testing> · <local://portswigger-subscription-bypass> · <local://recurly-security> · <local://stripe-subscription-security>
- **Gift card/voucher enumeration via predictable IDs or missing rate limits allows balance checking and theft**  
  `high_confidence` · score 0.89 · disproved by: Cryptographically random IDs, mandatory PIN, rate limiting, CAPTCHA, uniform errors, monitoring
  sources: <local://hackerone-gift-card-writeups> · <local://nist-gift-card> · <local://owasp-gift-card-testing> · <local://portswigger-gift-card> · <local://rate-limiting-best-practices>
- **Business context IDOR (BAC) allows accessing other users' business resources (orders, invoices, subscriptions) via predictable identifiers**  
  `high_confidence` · score 0.89 · disproved by: Object-level authorization, UUIDs with ACLs, permission checks, audit logging
  sources: <local://authorization-patterns> · <local://hackerone-bac-writeups> · <local://owasp-bac-testing> · <local://portswigger-bac> · <local://portswigger-idor>
- **Inventory race conditions (TOCTOU) allow overselling, negative stock, or reservation bypass in limited-quantity sales**  
  `high_confidence` · score 0.89 · disproved by: Atomic database operations, row locks, distributed locks, queue processing, optimistic locking
  sources: <local://db-atomic-operations> · <local://hackerone-inventory-writeups> · <local://optimistic-locking> · <local://portswigger-inventory-race> · <local://redis-distributed-locks>
- **Race conditions in checkout/ordering flow allow duplicate orders, inventory bypass, or reward duplication**  
  `high_confidence` · score 0.89 · disproved by: Atomic database operations, row-level locking, distributed locks, idempotency keys, queue processing
  sources: <local://concurrency-control-patterns> · <local://hackerone-race-writeups> · <local://owasp-race-condition> · <local://portswigger-race-conditions> · <local://turbo-intruder-github>
- **Gift card/voucher enumeration via predictable IDs or missing rate limits allows balance checking and theft**  
  `high_confidence` · score 0.89 · disproved by: Cryptographically random IDs, mandatory PIN, rate limiting, CAPTCHA, uniform errors, monitoring
  sources: <local://hackerone-gift-card-writeups> · <local://nist-gift-card> · <local://owasp-gift-card-testing> · <local://portswigger-gift-card> · <local://rate-limiting-best-practices>
- **Business context IDOR (BAC) allows accessing other users' business resources (orders, invoices, subscriptions) via predictable identifiers**  
  `high_confidence` · score 0.89 · disproved by: Object-level authorization, UUIDs with ACLs, permission checks, audit logging
  sources: <local://authorization-patterns> · <local://hackerone-bac-writeups> · <local://owasp-bac-testing> · <local://portswigger-bac> · <local://portswigger-idor>
- **Inventory race conditions (TOCTOU) allow overselling, negative stock, or reservation bypass in limited-quantity sales**  
  `high_confidence` · score 0.89 · disproved by: Atomic database operations, row locks, distributed locks, queue processing, optimistic locking
  sources: <local://db-atomic-operations> · <local://hackerone-inventory-writeups> · <local://optimistic-locking> · <local://portswigger-inventory-race> · <local://redis-distributed-locks>
- **Race conditions in checkout/ordering flow allow duplicate orders, inventory bypass, or reward duplication**  
  `high_confidence` · score 0.89 · disproved by: Atomic database operations, row-level locking, distributed locks, idempotency keys, queue processing
  sources: <local://concurrency-control-patterns> · <local://hackerone-race-writeups> · <local://owasp-race-condition> · <local://portswigger-race-conditions> · <local://turbo-intruder-github>
- **API rate limit bypass via header manipulation (X-Forwarded-For, X-Real-IP), parameter pollution, or distributed requests evades protections**  
  `high_confidence` · score 0.873 · disproved by: Server-side IP extraction, unified rate limit keys, canonical endpoints, auth-aware limits, monitoring
  sources: <local://api-gateway-rate-limiting> · <local://hackerone-rate-limit-writeups> · <local://owasp-rate-limiting> · <local://parameter-pollution> · <local://portswigger-rate-limit-bypass>
- **API rate limit bypass via header manipulation (X-Forwarded-For, X-Real-IP), parameter pollution, or distributed requests evades protections**  
  `high_confidence` · score 0.873 · disproved by: Server-side IP extraction, unified rate limit keys, canonical endpoints, auth-aware limits, monitoring
  sources: <local://api-gateway-rate-limiting> · <local://hackerone-rate-limit-writeups> · <local://owasp-rate-limiting> · <local://parameter-pollution> · <local://portswigger-rate-limit-bypass>
- **Loyalty/reward points manipulation via API parameter tampering or race conditions enables point theft or inflation**  
  `high_confidence` · score 0.854 · disproved by: Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails
  sources: <local://api-security-loyalty> · <local://fraud-detection-loyalty> · <local://hackerone-loyalty-writeups> · <local://owasp-bizlogic> · <local://portswigger-loyalty-points>
- **Loyalty/reward points manipulation via API parameter tampering or race conditions enables point theft or inflation**  
  `high_confidence` · score 0.854 · disproved by: Server-side balance validation, atomic transactions, rate limiting, fraud detection, audit trails
  sources: <local://api-security-loyalty> · <local://fraud-detection-loyalty> · <local://hackerone-loyalty-writeups> · <local://owasp-bizlogic> · <local://portswigger-loyalty-points>
- **Multi-step workflow bypass (skip steps, reorder, repeat) enables unauthorized state transitions and privilege escalation**  
  `high_confidence` · score 0.8265 · disproved by: Server-side state machine, prerequisite validation, per-step CSRF, one-time tokens, audit logging
  sources: <local://hackerone-workflow-writeups> · <local://owasp-bizlogic-testing> · <local://portswigger-logic-flaws> · <local://portswigger-workflow-bypass> · <local://state-machine-security>
- **Multi-step workflow bypass (skip steps, reorder, repeat) enables unauthorized state transitions and privilege escalation**  
  `high_confidence` · score 0.8265 · disproved by: Server-side state machine, prerequisite validation, per-step CSRF, one-time tokens, audit logging
  sources: <local://hackerone-workflow-writeups> · <local://owasp-bizlogic-testing> · <local://portswigger-logic-flaws> · <local://portswigger-workflow-bypass> · <local://state-machine-security>
- **Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards**  
  `high_confidence` · score 0.799 · disproved by: Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting
  sources: <local://device-fingerprinting> · <local://fraud-detection-referral> · <local://hackerone-referral-writeups> · <local://owasp-referral-testing> · <local://portswigger-referral-abuse>
- **Referral program abuse via automated account creation, self-referral, or reward manipulation inflates user metrics and drains rewards**  
  `high_confidence` · score 0.799 · disproved by: Email/phone verification, fraud scoring, referral graph analysis, reward delays, CAPTCHA, device fingerprinting
  sources: <local://device-fingerprinting> · <local://fraud-detection-referral> · <local://hackerone-referral-writeups> · <local://owasp-referral-testing> · <local://portswigger-referral-abuse>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
