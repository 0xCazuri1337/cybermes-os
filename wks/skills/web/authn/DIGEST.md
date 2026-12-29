<!-- GENERATED from db/wks.db — do not edit -->
# Authentication Failures

> surface: `identity` · CWE: 287 · OWASP: A07:2021
> maturity: **researching** — 9 items, 9 supported, 0 FP rules, 0 chains

The mechanism that establishes identity can be bypassed, reused, or subverted end to end.

**Aliases:** authentication bypass, weak login, password reset flaw, mfa bypass, account takeover

## Technique

- **MFA Bypass via SMS Interception (SIM Swapping, SS7)**  
  `high_confidence` · score 0.854 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://owasp.org/www-community/attacks/SMS_Interception> · <https://www.nist.gov/publications/draft-nist-special-publication-800-63-3-digital-identity-guidelines> · <local://tool_output>
- **SMS-based MFA is vulnerable to SIM swapping and SS7 interception attacks**  
  `high_confidence` · score 0.835 · disproved by: FIDO2/WebAuthn hardware keys, TOTP authenticator apps, push-based MFA, no SMS fallback
  sources: <local://fido2-webauthn> · <local://nist-800-63-3> · <local://owasp-sms-interception> · <local://sim-swapping> · <local://ss7-interception>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
