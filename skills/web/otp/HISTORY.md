# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-03 05:00 — 1 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
(initial generation, 2026-10-03)
```

## 2026-10-04 00:43 — 85 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- otp@current
+++ otp@new
@@ -18,48 +18,63 @@
 
 ## Recon signals (where to look)
 
-- Prompt volume that does not correspond to a user-initiated login is the observable signature of second-factor request generation, and it is what a log review should key on.
+- Prompt volume that does not correspond to a user-initiated login is the observable signature of second-factor request generation, and it is what a log review should key on.  _(merged 1 duplicate row(s))_
   - **Disproof:** If a deployment's second-factor provider shows one prompt per interactive login and never fires prompts that the user did not start, this signal never appears and the detection has nothing to match.
   - Sources: <https://attack.mitre.org/techniques/T1621/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
 ## Techniques (what to change)
 
-- Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.
-  - **Disproof:** If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.
+- A hardware token in an attacker's hands emits codes on its own, so stealing the device removes the need for the PIN or unlock code that would otherwise gate each request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A stolen token that refuses to produce a code until a PIN or device unlock code is entered leaves the holder with no usable code and closes this path.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-- Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.
+- A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the second factor is a phishing-resistant authenticator that binds to the legitimate origin, the relayed request never produces an accepted assertion and no code or session reaches the operator.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+- A second factor delivered over SMS or voice can be taken by an attacker who moves the victim's phone number to a carrier SIM they control, without touching the account password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the account's second factor never depends on the victim's telephone number, a successful number transfer yields no code and this path produces nothing.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+- Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A burst of second-factor prompts appears for an account with no matching user-initiated login, and the requests stop only when an approval lands; if prompts cease without an approval and no access follows, the fatigue attempt failed.
   - Sources: <https://attack.mitre.org/techniques/T1621/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
-- A hardware token in an attacker's hands emits codes on its own, so stealing the device removes the need for the PIN or unlock code that would otherwise gate each request.
-  - **Disproof:** A stolen token that refuses to produce a code until a PIN or device unlock code is entered leaves the holder with no usable code and closes this path.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-- A second factor delivered over SMS or voice can be taken by an attacker who moves the victim's phone number to a carrier SIM they control, without touching the account password.
-  - **Disproof:** If the account's second factor never depends on the victim's telephone number, a successful number transfer yields no code and this path produces nothing.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-- A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later.
-  - **Disproof:** If the second factor is a phishing-resistant authenticator that binds to the legitimate origin, the relayed request never produces an accepted assertion and no code or session reaches the operator.
+- Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
 
 ## False-positive rules (when to reject it)
 
-- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An authentication flow whose second factor fails open, or which falls " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Time-based one-time passwords derive every code from one shared seed h" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
 ## Defence bypasses
 
-- A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.
+- A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+- A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.  _(merged 1 duplicate row(s))_
   - **Disproof:** Submitting a large number of distinct code values against one account's verification step and observing that no lockout, delay or rejection response ever appears: the attacker is not being throttled.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-- A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.
-  - **Disproof:** Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-- An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.
+- An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Force the second-factor call to fail (block the endpoint, starve it) and log in: if the session is still established, the flow fails open and the downgrade is real.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/otp/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id otp`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- otp@current
+++ otp@new
@@ -64,10 +64,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Test replay and rate-limit on the OTP itself, separately from the session it issues.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 11 (supported 11), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- otp@current
+++ otp@new
@@ -75,6 +75,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/otp/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id otp`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:31 — 23 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 11 items, 11 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
 
@@ -32,6 +32,9 @@
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
 - A second factor delivered over SMS or voice can be taken by an attacker who moves the victim's phone number to a carrier SIM they control, without touching the account password.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account's second factor never depends on the victim's telephone number, a successful number transfer yields no code and this path produces nothing.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+- An endpoint that changes the registered phone number or rebinds an enrolled OTP authenticator without re-authenticating the factor already bound to the account is itself an authenticator-binding operation: reaching it with nothing but the session cookie moves SMS or voice one-time-password delivery to a destination the attacker controls, so the next challenge completes without the second factor ever being satisfied.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the change endpoint refuses the request unless the caller supplies a current authenticator output from the factor already bound to the account: submit the same request with the session cookie alone and observe a 401/403 or a challenge-for-code response instead of a success, and the rebind never happens. An endpoint that also invalidates every code already issued to the previous destination and sends the notice of the change to an address the request did not control closes the path outright, because the attacker controls the new destination but never reads a code from it.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
 - Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A burst of second-factor prompts appears for an account with no matching user-initiated login, and the requests stop only when an approval lands; if prompts cease without an approval and no access follows, the fatigue attempt failed.
```

## 2026-10-31 06:41 — 35 diff lines
- items: 12 (supported 9), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- otp@current
+++ otp@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 12 items, 9 supported, 0 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
 
@@ -45,10 +45,10 @@
 
 ## False-positive rules (when to reject it)
 
-- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An authentication flow whose second factor fails open, or which falls " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Time-based one-time passwords derive every code from one shared seed h" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
 
@@ -57,7 +57,7 @@
 - A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.  _(merged 1 duplicate row(s))_
   - **Disproof:** Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-- A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.  _(merged 1 duplicate row(s))_
+- A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Submitting a large number of distinct code values against one account's verification step and observing that no lockout, delay or rejection response ever appears: the attacker is not being throttled.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
 - An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 9), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- otp@current
+++ otp@new
@@ -77,7 +77,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/otp/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id otp`
+Full class document: `skills/web/otp/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id otp`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 9), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- otp@current
+++ otp@new
@@ -5,7 +5,8 @@
 
 # One-time password endpoints — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:36 — 36 diff lines
- items: 15 (supported 12), FP rules 0, chains 1, state researching
- still missing: fp_rules

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 12 items, 9 supported, 0 FP rules, 1 chains
+> evidence: 15 items, 12 supported, 0 FP rules, 1 chains
 > maturity: **researching** — missing: fp_rules
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -44,6 +44,24 @@
   - **Disproof:** If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
 
+## Tests
+
+- A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies The distinguishing check is the response to the replayed code versus the response to a fresh code issued for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+
+## Validation bar (how to prove it)
+
+- An OTP verification endpoint with no strict attempt limit per account allows online guessing of a short numeric one-time code within its validity window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures The distinguishing check is the count of accepted incorrect-code attempts in one validity window for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+
+## Variants
+
+- An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time The distinguishing check is verification of the oldest collected code after a resend, compared with a never-issued code If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+
 ## Defence bypasses
 
 - A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 00:37 — 24 diff lines
- items: 15 (supported 12), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 15 items, 12 supported, 0 FP rules, 1 chains
+> evidence: 15 items, 12 supported, 1 FP rules, 1 chains
 > maturity: **researching** — missing: fp_rules
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -71,6 +71,12 @@
   - **Disproof:** Force the second-factor call to fail (block the endpoint, starve it) and log in: if the session is still established, the flow fails open and the downgrade is real.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
+## Rejected before you report
+
+- **A resend button on the OTP screen means the app resends codes indefinitely**
+  - Killed by: the endpoint stopped issuing after 3 resends and locked the account for 10 minutes, so resend is rate-limited server-side
+  - Rule: a resend control is not a finding until more than a small fixed number of resends are shown to issue distinct valid codes for one account
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:37 — 23 diff lines
- items: 15 (supported 12), FP rules 2, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 15 items, 12 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 15 items, 12 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
 
@@ -76,6 +76,9 @@
 - **A resend button on the OTP screen means the app resends codes indefinitely**
   - Killed by: the endpoint stopped issuing after 3 resends and locked the account for 10 minutes, so resend is rate-limited server-side
   - Rule: a resend control is not a finding until more than a small fixed number of resends are shown to issue distinct valid codes for one account
+- **A six-digit OTP code is brute-forceable because the code space is only one million**
+  - Killed by: the endpoint locked after 5 incorrect attempts and expired the code, so the small keyspace is defended by attempt limiting
+  - Rule: a short OTP code is not a finding until the number of accepted incorrect attempts in one window is shown to be large enough to matter
 
 
 ## Hunt procedure
```

## 2026-11-04 00:46 — 24 diff lines
- items: 15 (supported 11), FP rules 2, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 15 items, 12 supported, 2 FP rules, 1 chains
+> evidence: 15 items, 11 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -48,12 +48,6 @@
 
 - A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies The distinguishing check is the response to the replayed code versus the response to a fresh code issued for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
-
-## Validation bar (how to prove it)
-
-- An OTP verification endpoint with no strict attempt limit per account allows online guessing of a short numeric one-time code within its validity window.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures The distinguishing check is the count of accepted incorrect-code attempts in one validity window for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
 
 ## Variants
```

## 2026-11-04 02:51 — 21 diff lines
- items: 15 (supported 11), FP rules 3, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 15 items, 11 supported, 2 FP rules, 1 chains
+> evidence: 15 items, 11 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -73,6 +73,9 @@
 - **A six-digit OTP code is brute-forceable because the code space is only one million**
   - Killed by: the endpoint locked after 5 incorrect attempts and expired the code, so the small keyspace is defended by attempt limiting
   - Rule: a short OTP code is not a finding until the number of accepted incorrect attempts in one window is shown to be large enough to matter
+- **An OTP link endpoint that returns a welcome page proves OTP bypass**
+  - Killed by: the link without the code returned a login page and no session, while only the valid code created a session, so no bypass occurred
+  - Rule: a 200 on a link is not a session; require a session to be created without presenting a valid code before reporting OTP bypass
 
 
 ## Hunt procedure
```

## 2026-11-04 02:51 — 21 diff lines
- items: 15 (supported 11), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 15 items, 11 supported, 3 FP rules, 1 chains
+> evidence: 15 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -76,6 +76,9 @@
 - **An OTP link endpoint that returns a welcome page proves OTP bypass**
   - Killed by: the link without the code returned a login page and no session, while only the valid code created a session, so no bypass occurred
   - Rule: a 200 on a link is not a session; require a session to be created without presenting a valid code before reporting OTP bypass
+- **A backup code accepted once proves backup codes can be replayed**
+  - Killed by: the second replay was rejected as consumed and no new session was created, so the code did not replay
+  - Rule: a first acceptance is not replay; require a second acceptance of the same code before reporting OTP replay
 
 
 ## Hunt procedure
```

## 2026-11-04 03:04 — 75 diff lines
- items: 20 (supported 16), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 15 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 20 items, 16 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -27,40 +27,55 @@
 
 - A hardware token in an attacker's hands emits codes on its own, so stealing the device removes the need for the PIN or unlock code that would otherwise gate each request.  _(merged 1 duplicate row(s))_
   - **Disproof:** A stolen token that refuses to produce a code until a PIN or device unlock code is entered leaves the holder with no usable code and closes this path.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the second factor is a phishing-resistant authenticator that binds to the legitimate origin, the relayed request never produces an accepted assertion and no code or session reaches the operator.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - A second factor delivered over SMS or voice can be taken by an attacker who moves the victim's phone number to a carrier SIM they control, without touching the account password.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account's second factor never depends on the victim's telephone number, a successful number transfer yields no code and this path produces nothing.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - An endpoint that changes the registered phone number or rebinds an enrolled OTP authenticator without re-authenticating the factor already bound to the account is itself an authenticator-binding operation: reaching it with nothing but the session cookie moves SMS or voice one-time-password delivery to a destination the attacker controls, so the next challenge completes without the second factor ever being satisfied.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the change endpoint refuses the request unless the caller supplies a current authenticator output from the factor already bound to the account: submit the same request with the session cookie alone and observe a 401/403 or a challenge-for-code response instead of a success, and the rebind never happens. An endpoint that also invalidates every code already issued to the previous destination and sends the notice of the change to an address the request did not control closes the path outright, because the attacker controls the new destination but never reads a code from it.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A burst of second-factor prompts appears for an account with no matching user-initiated login, and the requests stop only when an approval lands; if prompts cease without an approval and no access follows, the fatigue attempt failed.
   - Sources: <https://attack.mitre.org/techniques/T1621/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
 ## Tests
 
 - A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies The distinguishing check is the response to the replayed code versus the response to a fresh code issued for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- An OTP test verifies a passwordless one-time login by comparing a login with the code against a baseline login attempt without the code.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a login session without presenting the code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- An OTP test verifies backup code consumption by comparing a replayed backup code against a baseline fresh backup code.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a replayed backup code that creates a session and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- An OTP test verifies multifactor session binding by comparing a session created after an authenticator approval against a baseline session without approval.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a session created without authenticator approval and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- An OTP test verifies one-time password checking by comparing an invalid code response against a baseline valid code response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a session granted without a valid code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- An OTP test verifies token replay rejection by comparing a second use of the same one-time token against a baseline first use.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a second acceptance of the same token and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
 ## Variants
 
 - An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time The distinguishing check is verification of the oldest collected code after a resend, compared with a never-issued code If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
 ## Defence bypasses
 
 - A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.  _(merged 1 duplicate row(s))_
   - **Disproof:** Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://pages.nist.gov/800-63-3/sp800-63b.html>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Force the second-factor call to fail (block the endpoint, starve it) and log in: if the session is still established, the flow fails open and the downgrade is real.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
```

## 2026-11-04 03:21 — 21 diff lines
- items: 20 (supported 17), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 20 items, 16 supported, 4 FP rules, 1 chains
+> evidence: 20 items, 17 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -76,6 +76,9 @@
 - A verification endpoint that accepts the same one-time value twice for one nonce can be replayed by anyone who observed that value during its short validity window.  _(merged 1 duplicate row(s))_
   - **Disproof:** Submit the identical code twice for the same login attempt: if the second submission is refused with a used-code or expired-code response, the value is single-use and no replay window exists.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- A verification step that never rate-limits or locks out an account lets an attacker keep guessing the short one-time code until a valid value is accepted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Submitting a large number of distinct code values against one account's verification step and observing that no lockout, delay or rejection response ever appears: the attacker is not being throttled.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Force the second-factor call to fail (block the endpoint, starve it) and log in: if the session is still established, the flow fails open and the downgrade is real.
   - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
```

## 2026-11-04 03:44 — 21 diff lines
- items: 21 (supported 18), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 20 items, 17 supported, 4 FP rules, 1 chains
+> evidence: 21 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -70,6 +70,9 @@
 - An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time The distinguishing check is verification of the oldest collected code after a resend, compared with a never-issued code If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- SMS OTP interception is an OTP variant where an SMS one-time code sent to a phone can be intercepted or SIM swapped and used to authenticate.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when SMS OTP codes cannot be used after SIM swap and the service requires an authenticator app code instead of SMS.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
 ## Defence bypasses
 
```

## 2026-11-04 03:44 — 21 diff lines
- items: 22 (supported 19), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 21 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 22 items, 19 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -70,6 +70,9 @@
 - An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the oldest code is rejected once a newer code for the same account has been issued, so only one code is live at a time The distinguishing check is verification of the oldest collected code after a resend, compared with a never-issued code If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- SMS OTP SIM swap takeover is an OTP variant where an attacker SIM swaps the victim phone number and intercepts the SMS one-time code to authenticate as the victim.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a SIM swap does not allow code interception and the service requires an authenticator app OTP instead of SMS, with SMS codes expiring after one use.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html> · <https://www.sans.org/blog/deploying-multi-factor-authentication-the-what-how-and-why>
 - SMS OTP interception is an OTP variant where an SMS one-time code sent to a phone can be intercepted or SIM swapped and used to authenticate.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when SMS OTP codes cannot be used after SIM swap and the service requires an authenticator app code instead of SMS.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
```

## 2026-11-04 05:17 — 21 diff lines
- items: 23 (supported 20), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 22 items, 19 supported, 4 FP rules, 1 chains
+> evidence: 23 items, 20 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -46,6 +46,9 @@
 
 ## Tests
 
+- A TOTP test is proven when the time-based OTP variant provides short-lived values, because each code expires after its time window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an expired code is still accepted and matches the baseline, so the values were not short-lived. The distinguishing check is the expired-code result versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc6238.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 - A one-time password endpoint that accepts the same OTP code a second time after successful verification proves the OTP is replayable rather than single use.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the second verification request is rejected and the session does not advance to authenticated state on replay, or a resend overwrites the old record so the old code no longer verifies The distinguishing check is the response to the replayed code versus the response to a fresh code issued for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
```

## 2026-11-04 16:26 — 11 diff lines
- items: 26 (supported 20), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 23 items, 20 supported, 4 FP rules, 1 chains
+> evidence: 26 items, 20 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
```

## 2026-11-05 00:27 — 30 diff lines
- items: 26 (supported 23), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 26 items, 20 supported, 4 FP rules, 1 chains
+> evidence: 26 items, 23 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -37,9 +37,18 @@
 - An endpoint that changes the registered phone number or rebinds an enrolled OTP authenticator without re-authenticating the factor already bound to the account is itself an authenticator-binding operation: reaching it with nothing but the session cookie moves SMS or voice one-time-password delivery to a destination the attacker controls, so the next challenge completes without the second factor ever being satisfied.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the change endpoint refuses the request unless the caller supplies a current authenticator output from the factor already bound to the account: submit the same request with the session cookie alone and observe a 401/403 or a challenge-for-code response instead of a success, and the rebind never happens. An endpoint that also invalidates every code already issued to the previous destination and sends the notice of the change to an address the request did not control closes the path outright, because the attacker controls the new destination but never reads a code from it.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- Helpdesk reset removes victim factor and accepts attacker enrollment, no in-person/verified proof.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Reset requires out-of-band verified identity + callback to registered contact; MFA reset not available by phone alone.
+  - Sources: <https://secportal.io/vulnerabilities/mfa-bypass> · <https://www.iproov.com/blog/account-recovery-process-help-desk-social-engineering>
+- OTP relayed by bot to attacker within validity window → session complete.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Phishing-resistant factor bound to origin required; SMS/voice code alone never advances to authenticated.
+  - Sources: <https://cybelangel.com/blog/otp-bots-2fa-telegram/> · <https://www.bachao.ai/blog/phishing-resistant-mfa-beyond-otp-sms>
 - Repeatedly triggering an account's second-factor prompts until the user approves one converts a second factor into a denial-of-service lever that ends in account access.  _(merged 1 duplicate row(s))_
   - **Disproof:** A burst of second-factor prompts appears for an account with no matching user-initiated login, and the requests stop only when an approval lands; if prompts cease without an approval and no access follows, the fatigue attempt failed.
   - Sources: <https://attack.mitre.org/techniques/T1621/> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- SMS recovery code issued on ported SIM yields full account recovery bypassing passkey.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Recovery requires passkey/hardware key or device swap/SIM change signals block SMS channel (NIST SP 800-63B).
+  - Sources: <https://workos.com/blog/what-is-account-takeover> · <https://www.bachao.ai/blog/phishing-resistant-mfa-beyond-otp-sms>
 - Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the codes cannot be reproduced locally from the seed value alone, because a server-held key or a per-request challenge also contributes to the output, seed theft yields no usable code generator.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
```

## 2026-11-05 10:22 — 24 diff lines
- items: 26 (supported 24), FP rules 4, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 26 items, 23 supported, 4 FP rules, 1 chains
+> evidence: 26 items, 24 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -77,6 +77,12 @@
   - **Disproof:** Wrong if the baseline request shows the same a second acceptance of the same token and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
+## Validation bar (how to prove it)
+
+- An OTP verification endpoint with no strict attempt limit per account allows online guessing of a short numeric one-time code within its validity window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures The distinguishing check is the count of accepted incorrect-code attempts in one validity window for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+
 ## Variants
 
 - An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.  _(merged 1 duplicate row(s))_
```

## 2026-11-05 12:34 — 27 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE — · OWASP —
-> evidence: 26 items, 24 supported, 4 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 OTP issuance, verification, and the stubs and nonces that look like issuance without being it.
@@ -83,6 +83,15 @@
   - **Disproof:** Refuted when the endpoint stops accepting verification attempts well before the code space is exhausted, or expires the code after a small fixed number of failures The distinguishing check is the count of accepted incorrect-code attempts in one validity window for the same account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
 
+## False-positive rules (when to reject it)
+
+- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "A reverse-proxy phishing relay placed between the user and the real login service passes traffic through untouched, so the one-time code and the resulting session are both captured live rather than replayed later." and "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An authentication flow whose second factor fails open, or which falls " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+- Reject a otp finding until it is distinguished from the adjacent behaviour this class also covers. "An authentication flow whose second factor fails open, or which falls back to a legacy endpoint that does not enforce the same requirement, grants access with a lower-assurance factor than policy assumes." and "Time-based one-time passwords derive every code from one shared seed handed to the user's authenticator at enrolment, so obtaining that seed lets an attacker generate acceptable codes indefinitely." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Time-based one-time passwords derive every code from one shared seed h" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://attack.mitre.org/techniques/T1556/006/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>
+
 ## Variants
 
 - An OTP resend flow that issues a new code without overwriting the old record leaves every previously issued code valid at the same time, widening the guessing window.  _(merged 1 duplicate row(s))_
```

## 2026-11-29 04:15 — 11 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- otp@current
+++ otp@new
@@ -1,6 +1,8 @@
 ---
 name: otp-hunting
 description: Use when hunting One-time password endpoints in a identity target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
