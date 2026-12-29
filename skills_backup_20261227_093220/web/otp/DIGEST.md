<!-- GENERATED from db/wks.db — do not edit -->
# One-time password endpoints

> surface: `identity` · CWE: — · OWASP: —
> maturity: **mature** — 26 items, 26 supported, 6 FP rules, 1 chains

OTP issuance, verification, and the stubs and nonces that look like issuance without being it.

## Signal

- **Prompt volume that does not correspond to a user-initiated login is the observable signature of second-factor request generation, and it is what a log review should key on.**  
  `high_confidence` · score 0.8415 · disproved by: If a deployment's second-factor provider shows one prompt per interactive login and never fires prompts that the user did not start, this signal never appears and the detection has nothing to match.
  sources: <https://attack.mitre.org/techniques/T1621/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>

## Technique

- **An endpoint that changes the registered phone number or rebinds an enrolled OTP authenticator without re-authenticating the factor already bound to the account is itself an authenticator-binding operation: reaching it with nothing but the session cookie moves SMS or voice one-time-password delivery to a destination the attacker controls, so the next challenge completes without the second factor ever being satisfied.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the change endpoint refuses the request unless the caller supplies a current authenticator output from the factor already bound to the account: submit the same request with the session cookie alone and observe a 401/403 or a challenge-for-code response instead of a success, and the rebind never happens. An endpoint that also invalidates every code already issued to the previous destination and sends the notice of the change to an address the request did not control closes the path outright, because the attacker controls the new destination but never reads a code from it.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.**  
  `high_confidence` · score 0.905 · disproved by: A burst of second-factor prompts appears for an account with no matching user-initiated login, and the requests stop only when an approval lands; if prompts cease without an approval and no access follows, the fatigue attempt failed.
  sources: <https://attack.mitre.org/techniques/T1621/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.**  
  `high_confidence` · score 0.85 · disproved by: If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A second factor delivered over SMS or voice can be taken by an attacker who moves the victim's phone number to a carrier SIM they control, without touching the account password.**  
  `high_confidence` · score 0.85 · disproved by: If the account's second factor never depends on the victim's telephone number, a successful number transfer yields no code and this path produces nothing.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A hardware token in an attacker's hands emits codes on its own, so stealing the device removes the need for the PIN or unlock code that would otherwise gate each request.**  
  `high_confidence` · score 0.8415 · disproved by: A stolen token that refuses to produce a code until a PIN or device unlock code is entered leaves the holder with no usable code and closes this path.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later.**  
  `high_confidence` · score 0.8415 · disproved by: If the second factor is a phishing-resistant authenticator that binds to the legitimate origin, the relayed request never produces an accepted assertion and no code or session reaches the operator.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **OTP relayed by bot to attacker within validity window → session complete.**  
  `supported` · score 0.7125 · disproved by: Phishing-resistant factor bound to origin required; SMS/voice code alone never advances to authenticated.
  sources: <https://cybelangel.com/blog/otp-bots-2fa-telegram/> · <https://www.bachao.ai/blog/phishing-resistant-mfa-beyond-otp-sms>
- **Helpdesk reset removes victim factor and accepts attacker enrollment, no in-person/verified proof.**  
  `supported` · score 0.7125 · disproved by: Reset requires out-of-band verified identity + callback to registered contact; MFA reset not available by phone alone.
  sources: <https://secportal.io/vulnerabilities/mfa-bypass> · <https://www.iproov.com/blog/account-recovery-process-help-desk-social-engineering>
- **SMS recovery code issued on ported SIM yields full account recovery bypassing passkey.**  
  `supported` · score 0.7125 · disproved by: Recovery requires passkey/hardware key or device swap/SIM change signals block SMS channel (NIST SP 800-63B).
  sources: <https://workos.com/blog/what-is-account-takeover> · <https://www.bachao.ai/blog/phishing-resistant-mfa-beyond-otp-sms>

## Test

- **An OTP test verifies backup code consumption by comparing a replayed backup code against a baseline fresh backup code.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a replayed backup code that creates a session and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **An OTP test verifies multifactor session binding by comparing a session created after an authenticator approval against a baseline session without approval.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a session created without authenticator approval and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **An OTP test verifies one-time password checking by comparing an invalid code response against a baseline valid code response.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a session granted without a valid code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **An OTP test verifies a passwordless one-time login by comparing a login with the code against a baseline login attempt without the code.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a login session without presenting the code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **An OTP test verifies token replay rejection by comparing a second use of the same one-time token against a baseline first use.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same a second acceptance of the same token and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A TOTP test is proven when the time-based OTP variant provides short-lived values, because each code expires after its time window.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when an expired code is still accepted and matches the baseline, so the values were not short-lived. The distinguishing check is the expired-code result versus the baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc6238.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies The distinguishing check is the response to the replayed code versus the response to a fresh code issued for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>

## Validation

- **An OTP verification endpoint with no strict attempt limit per account allows online guessing of a short numeric one-time code within its validity window.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures The distinguishing check is the count of accepted incorrect-code attempts in one validity window for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>

## Fp Rule

- **Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.94 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An authentication flow whose second factor fails open, or which falls " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.9125 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Time-based one-time passwords derive every code from one shared seed h" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>

## Variant

- **SMS OTP interception is an OTP variant where an SMS one-time code sent to a phone can be intercepted or SIM swapped and used to authenticate.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when SMS OTP codes cannot be used after SIM swap and the service requires an authenticator app code instead of SMS.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time The distinguishing check is verification of the oldest collected code after a resend, compared with a never-issued code If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **SMS OTP SIM swap takeover is an OTP variant where an attacker SIM swaps the victim phone number and intercepts the SMS one-time code to authenticate as the victim.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when a SIM swap does not allow code interception and the service requires an authenticator app OTP instead of SMS, with SMS codes expiring after one use.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://www.sans.org/blog/deploying-multi-factor-authentication-the-what-how-and-why>

## Bypass

- **An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.**  
  `high_confidence` · score 0.905 · disproved by: Force the second-factor call to fail (block the endpoint, starve it) and log in: if the session is still established, the flow fails open and the downgrade is real.
  sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.**  
  `high_confidence` · score 0.869 · disproved by: Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.**  
  `high_confidence` · score 0.866 · disproved by: Submitting a large number of distinct code values against one account's verification step and observing that no lockout, delay or rejection response ever appears: the attacker is not being throttled.
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>

## False-positive rules

- **Hypothesis:** A resend button on the OTP screen means the app resends codes indefinitely
  - **Invalidated by:** the endpoint stopped issuing after 3 resends and locked the account for 10 minutes, so resend is rate-limited server-side
  - **Rule:** a resend control is not a finding until more than a small fixed number of resends are shown to issue distinct valid codes for one account

- **Hypothesis:** A six-digit OTP code is brute-forceable because the code space is only one million
  - **Invalidated by:** the endpoint locked after 5 incorrect attempts and expired the code, so the small keyspace is defended by attempt limiting
  - **Rule:** a short OTP code is not a finding until the number of accepted incorrect attempts in one window is shown to be large enough to matter

- **Hypothesis:** An OTP link endpoint that returns a welcome page proves OTP bypass
  - **Invalidated by:** the link without the code returned a login page and no session, while only the valid code created a session, so no bypass occurred
  - **Rule:** a 200 on a link is not a session; require a session to be created without presenting a valid code before reporting OTP bypass

- **Hypothesis:** A backup code accepted once proves backup codes can be replayed
  - **Invalidated by:** the second replay was rejected as consumed and no new session was created, so the code did not replay
  - **Rule:** a first acceptance is not replay; require a second acceptance of the same code before reporting OTP replay
