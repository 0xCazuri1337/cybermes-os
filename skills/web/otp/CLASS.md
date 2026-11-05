<!-- GENERATED from db/wks.db — do not edit -->
# One-time password endpoints

## Definition

OTP issuance, verification, and the stubs and nonces that look like issuance without being it.

- **CWE:** None
- **OWASP:** None
- **Surface:** identity

Canonical home for `otp`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **identity**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**Prompt volume that does not correspond to a user-initiated login is the observable signature of second-factor request generation, and it is what a log review should key on.**

AN0449 Monitor for excessive or anomalous MFA push notifications or token requests, especially when login attempts originate from unusual IPs or geolocations and do not correspond to legitimate user-initiated sessions.

*Disproof:* If a deployment's second-factor provider shows one prompt per interactive login and never fires prompts that the user did not start, this signal never appears and the detection has nothing to match.

## Exploitation

**An endpoint that changes the registered phone number or rebinds an enrolled OTP authenticator without re-authenticating the factor already bound to the account is itself an authenticator-binding operation: reaching it with nothing but the session cookie moves SMS or voice one-time-password delivery to a destination the attacker controls, so the next challenge completes without the second factor ever being satisfied.**

Probe the account-settings surface rather than the login surface. Request the endpoint that edits the registered phone number, the SMS/voice destination, or the enrolled authenticator -- typically a JSON POST to a path such as /account/security/phone, /api/user/mfa or /settings/mfa -- carrying only the session cookie, and record the exact response: a 200/204 with the new destination echoed back means the change applied, while a 401/403 or a challenge-for-code response means the server demanded a fresh proof from the factor already bound. If the change applied, request a login challenge in the same session and compare where the code is delivered against the previous destination. Three observations separate a real rebind from a well-built endpoint, and each is worth recording separately: codes stop arriving at the previous destination, codes already issued to it are rejected afterwards, and a notice of the change is pushed over a channel the request did not control. Where the endpoint answers 200 but still invalidates outstanding codes or notifies an independent channel, the attacker holds a number that never receives anything, so the endpoint is worth reporting as a hardening defect rather than as OTP delivery takeover.

*Disproof:* Refuted when the change endpoint refuses the request unless the caller supplies a current authenticator output from the factor already bound to the account: submit the same request with the session cookie alone and observe a 401/403 or a challenge-for-code response instead of a success, and the rebind never happens. An endpoint that also invalidates every code already issued to the previous destination and sends the notice of the change to an address the request did not control closes the path outright, because the attacker controls the new destination but never reads a code from it.

**Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.**

A cheaper and easier alternative to hardware tokens is using software to generate Time-based One-Time Password (TOTP) codes. This would typically involve the user installing a TOTP application on their mobile phone, and then scanning a QR code provided by the web application which provides the initial seed. The authenticator app then generates a six digit number every 60 seconds, in much the same way as a hardware token.

*Disproof:* If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.

**Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.**

In some cases, adversaries may continuously repeat login attempts in order to bombard users with MFA push notifications, SMS messages, and phone calls, potentially resulting in the user finally accepting the authentication request in response to "MFA fatigue."

*Disproof:* A burst of second-factor prompts appears for an account with no matching user-initiated login, and the requests stop only when an approval lands; if prompts cease without an approval and no access follows, the fatigue attempt failed.

**A hardware token in an attacker's hands emits codes on its own, so stealing the device removes the need for the PIN or unlock code that would otherwise gate each request.**

Hardware OTP Tokens ¶ Hardware OTP Tokens generate a constantly changing numeric codes, which must be submitted when authenticating. Most well-known of these is the RSA SecureID , which generates a six digit number that changes every 60 seconds. Pros ¶ As the tokens are separate physical devices, they are almost impossible for an attacker to compromise remotely. Tokens can be used without requiring the user to have a mobile phone or other device. Cons ¶ Deploying physical tokens to users is expensive and complicated. If a user loses their token it could take a significant amount of time to purchase and ship them a new one. Some implementations require a backend server, which can introduce new vulnerabilities as well as a single point of failure. Stolen tokens can be used without a PIN or device unlock code.

*Disproof:* A stolen token that refuses to produce a code until a PIN or device unlock code is entered leaves the holder with no usable code and closes this path.

**A second factor delivered over SMS or voice can be taken by an attacker who moves the victim's phone number to a carrier SIM they control, without touching the account password.**

SIM Swap and Phone Number Takeover ¶ Attackers convince a telecommunications provider to transfer a victim's phone number, allowing interception of SMS or voice-based one-time passwords. Mitigations ¶ Encourage carrier account PINs or port-out protection where available to reduce unauthorized number transfers. Monitor for unexpected phone-number changes or SIM replacement events. Prefer phishing-resistant authenticators or TOTP instead of SMS/voice OTP.

*Disproof:* If the account's second factor never depends on the victim's telephone number, a successful number transfer yields no code and this path produces nothing.

**A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later.**

Real-Time Phishing Using Reverse Proxies ¶ Attackers use reverse-proxy phishing frameworks (such as Evilginx, Modlishka, and Muraena) to present convincing copies of legitimate login pages. These frameworks relay authentication traffic between the user and the legitimate service, allowing attackers to capture credentials and session tokens in real-time. Mitigations ¶ Monitor for anomalous authentication and session activity that may indicate credential or session compromise (for example, impossible travel, new ASN, or sudden MFA method changes). Use phishing-resistant authenticators (see Passkeys section), which bind authentication to the legitimate origin and are resistant to real-time phishing attacks.

*Disproof:* If the second factor is a phishing-resistant authenticator that binds to the legitimate origin, the relayed request never produces an accepted assertion and no code or session reaches the operator.

**OTP relayed by bot to attacker within validity window → session complete.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: AI-voice-cloned OTP bots live relay (2025)

*Disproof:* Phishing-resistant factor bound to origin required; SMS/voice code alone never advances to authenticated.

**Helpdesk reset removes victim factor and accepts attacker enrollment, no in-person/verified proof.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: Helpdesk MFA reset via voice-clone / breached-data social engineering (2024-2025)

*Disproof:* Reset requires out-of-band verified identity + callback to registered contact; MFA reset not available by phone alone.

**SMS recovery code issued on ported SIM yields full account recovery bypassing passkey.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: OTP recovery fallback weaker than primary (2024-2025)

*Disproof:* Recovery requires passkey/hardware key or device swap/SIM change signals block SMS channel (NIST SP 800-63B).

## Variations

**A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.**

5.2.2 Rate Limiting (Throttling) When required by the authenticator type descriptions in Section 5.1 , the verifier SHALL implement controls to protect against online guessing attacks. Unless otherwise specified in the description of a given authenticator, the verifier SHALL limit consecutive failed authentication attempts on a single account to no more than 100.

*Disproof:* Submitting a large number of distinct code values against one account's verification step and observing that no lockout, delay or rejection response ever appears: the attacker is not being throttled.

**A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.**

5.1.4.1 Single-Factor OTP Authenticators Single-factor OTP authenticators contain two persistent values. The first is a symmetric key that persists for the device's lifetime. The second is a nonce that is either changed each time the authenticator is used or is based on a real-time clock. The secret key and its algorithm SHALL provide at least the minimum security strength specified in the latest revision of SP 800-131A (112 bits as of the date of this publication). The nonce SHALL be of sufficient length to ensure that it is unique for each operation of the device over its lifetime. OTP authenticators - particularly software-based OTP generators - SHOULD discourage and SHALL NOT facilitate the cloning of the secret key onto multiple devices. The authenticator output is obtained by using an approved block cipher or hash function to combine the key and nonce in a secure manner. The authenticator output MAY be truncated to as few as 6 decimal digits (approximately 20 bits of entropy). If the nonce used to generate the authenticator output is based on a real-time clock, the nonce SHALL be changed at least once every 2 minutes. The OTP value associated with a given nonce SHALL be accepted only once.

*Disproof:* Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.

**An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.**

Adversaries may disable or modify multi-factor authentication (MFA) mechanisms to enable persistent access to compromised accounts. Once adversaries have gained access to a network by either compromising an account lacking MFA or by employing an MFA bypass method such as Multi-Factor Authentication Request Generation , adversaries may leverage their access to modify or completely disable MFA defenses. This can be accomplished by abusing legitimate features, such as excluding users from Azure AD Conditional Access Policies, registering a new yet vulnerable/adversary-controlled MFA method, or by manually patching MFA programs and configuration files to bypass expected functionality. [1] [2] For example, modifying the Windows hosts file ( C:\windows\system32\drivers\etc\hosts ) to redirect MFA calls to localhost instead of an MFA server may cause the MFA process to fail. If a "fail open" policy is in place, any otherwise successful authentication attempt may be granted access without enforcing MFA.

*Disproof:* Force the second-factor call to fail (block the endpoint, starve it) and log in: if the session is still established, the flow fails open and the downgrade is real.

**SMS OTP interception is an OTP variant where an SMS one-time code sent to a phone can be intercepted or SIM swapped and used to authenticate.**

Mechanism: SMS OTP sends a one-time code by text to a phone, so an attacker who intercepts that SMS or swaps the SIM can use the code to authenticate. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when SMS OTP codes cannot be used after SIM swap and the service requires an authenticator app code instead of SMS.

**SMS OTP SIM swap takeover is an OTP variant where an attacker SIM swaps the victim phone number and intercepts the SMS one-time code to authenticate as the victim.**

Mechanism: SMS OTP sends a one-time code by text to the registered phone number, so an attacker who SIM swaps that number intercepts the SMS OTP code and uses it to authenticate as the victim. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when a SIM swap does not allow code interception and the service requires an authenticator app OTP instead of SMS, with SMS codes expiring after one use.

**An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.**

Overwrite-on-resend is the control that keeps only one live code per account at any moment. Test procedure: request one OTP code for a test account and record it, then trigger resend repeatedly and collect each newly issued code. Verify the oldest collected code after the newest code has been issued and compare the response with a code that was never issued for the account. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time The distinguishing check is verification of the oldest collected code after a resend, compared with a never-issued code If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.otp.auto.01` — otp: observe, exercise, confirm (goal: `Establish, exercise and confirm a otp condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later.

Adjacent behaviour that produces the same observable result: An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An authentication flow whose second factor fails open, or which falls " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.

Adjacent behaviour that produces the same observable result: Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Time-based one-time passwords derive every code from one shared seed h" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
**Hypothesis:** A resend button on the OTP screen means the app resends codes indefinitely
- Invalidated by: the endpoint stopped issuing after 3 resends and locked the account for 10 minutes, so resend is rate-limited server-side
- **Rejection rule:** a resend control is not a finding until more than a small fixed number of resends are shown to issue distinct valid codes for one account

**Hypothesis:** A six-digit OTP code is brute-forceable because the code space is only one million
- Invalidated by: the endpoint locked after 5 incorrect attempts and expired the code, so the small keyspace is defended by attempt limiting
- **Rejection rule:** a short OTP code is not a finding until the number of accepted incorrect attempts in one window is shown to be large enough to matter

**Hypothesis:** A backup code accepted once proves backup codes can be replayed
- Invalidated by: the second replay was rejected as consumed and no new session was created, so the code did not replay
- **Rejection rule:** a first acceptance is not replay; require a second acceptance of the same code before reporting OTP replay

**Hypothesis:** An OTP link endpoint that returns a welcome page proves OTP bypass
- Invalidated by: the link without the code returned a login page and no session, while only the valid code created a session, so no bypass occurred
- **Rejection rule:** a 200 on a link is not a session; require a session to be created without presenting a valid code before reporting OTP bypass

## Validation

**An OTP verification endpoint with no strict attempt limit per account allows online guessing of a short numeric one-time code within its validity window.**

A short numeric OTP has a small keyspace, so the attempt limit is the only thing standing between the endpoint and online guessing. Test procedure: issue one OTP code for a test account, then submit a sequence of incorrect codes for that same account in a single validity window and count how many verification attempts the endpoint accepts before it locks or expires the code. Compare the number of accepted attempts against the code space implied by the code length and record the response for each attempt. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures The distinguishing check is the count of accepted incorrect-code attempts in one validity window for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A TOTP test is proven when the time-based OTP variant provides short-lived values, because each code expires after its time window.**

Test procedure: record the OTP result inside its time window as the baseline, then replay the same code after the window and compare the result against the baseline and against a wrong code as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A code accepted inside the window but rejected after it proves short-lived TOTP values.

*Disproof:* Refuted when an expired code is still accepted and matches the baseline, so the values were not short-lived. The distinguishing check is the expired-code result versus the baseline.

**An OTP test verifies backup code consumption by comparing a replayed backup code against a baseline fresh backup code.**

Probe procedure: compare backup code consumption for multifactor login by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same a replayed backup code that creates a session and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An OTP test verifies multifactor session binding by comparing a session created after an authenticator approval against a baseline session without approval.**

Probe procedure: compare multifactor authenticator approval and session creation by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same a session created without authenticator approval and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An OTP test verifies one-time password checking by comparing an invalid code response against a baseline valid code response.**

Probe procedure: compare one-time password verification response by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same a session granted without a valid code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An OTP test verifies a passwordless one-time login by comparing a login with the code against a baseline login attempt without the code.**

Probe procedure: compare passwordless one-time login with a code by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same a login session without presenting the code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An OTP test verifies token replay rejection by comparing a second use of the same one-time token against a baseline first use.**

Probe procedure: compare one-time token single use enforcement by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same a second acceptance of the same token and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.**

OWASP requires OTPs to be single use and invalidated on successful verification, which makes replay the defining probe. Test procedure: request a legitimate OTP for a test account, verify it once and record the success response, then replay the identical OTP code in a second verification request and compare the response status and session state against the first. Also request a resend and check whether the old code still verifies after the new code is issued. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies The distinguishing check is the response to the replayed code versus the response to a fresh code issued for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1556/006/>
  - <https://attack.mitre.org/techniques/T1621/>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
  - <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
- **cybelangel.com** (research)
  - <https://cybelangel.com/blog/otp-bots-2fa-telegram/>
- **pages.nist.gov** (taxonomy)
  - <https://pages.nist.gov/800-63-3/sp800-63b.html>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc6238.html>
- **sans.org** (writeup)
  - <https://www.sans.org/blog/deploying-multi-factor-authentication-the-what-how-and-why>
- **secportal.io** (research)
  - <https://secportal.io/vulnerabilities/mfa-bypass>
- **workos.com** (research)
  - <https://workos.com/blog/what-is-account-takeover>
- **www.bachao.ai** (research)
  - <https://www.bachao.ai/blog/phishing-resistant-mfa-beyond-otp-sms>
- **www.iproov.com** (research)
  - <https://www.iproov.com/blog/account-recovery-process-help-desk-social-engineering>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
