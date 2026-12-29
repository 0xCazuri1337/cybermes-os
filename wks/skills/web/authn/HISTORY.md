# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 54 (supported 48), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 00:50 — 220 diff lines
- items: 8 (supported 4), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,203 +15,28 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 54 items, 48 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 8 items, 4 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
 
 **Also called:** authentication bypass, weak login, password reset flaw, mfa bypass, account takeover
 
 
-## Prerequisites (do not start without these)
-
-- SAML assertions fail to verify when the service provider and identity provider disagree on XML canonicalization, because the hashed byte representation of the same logical content then differs.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If an unmodified assertion from the same identity provider validates reliably, canonicalization disagreement is not the cause of the observed failure.
-  - Sources: <https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/>
-
-## Recon signals (where to look)
-
-- A JSON response body that states whether 2FA authentication succeeded is the field to manipulate, because the client-visible success value is what the 2FA check may be read from.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Editing the success field in the 2FA response body leaves the session unauthenticated because the server records the verified state independently of the returned JSON.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md>
-
 ## Techniques (what to change)
 
-- A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A feature of more advanced applications is the ability to require different auth”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the trace feature is disabled in the production build or the handler requires the server's root authentication, or request-body logging redacts credential fields, then no other user's plaintext credentials are recoverable.
-  - Sources: <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/> · <https://www.zaproxy.org/docs/alerts/10095/>
-- Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Additionally, if the client is behind an enterprise proxy that performs SSL/TLS ”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Alternatively, a single sign-on solution may authenticate the user and allow the”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- App token obtained via user consent accepted by M365/Google API after password change.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Revocation kills refresh token on password/MFA reset; enterprise consent requires admin approval, user cannot grant.
-  - Sources: <https://abnormal.ai/blog/how-threat-actors-evade-phish-resistant-security> · <https://pushsecurity.com/blog/mfa-downgrade-attacks> · <https://secportal.io/vulnerabilities/mfa-bypass>
-- Attacker registers/links attacker IdP account to victim email; victim later sign-in lands in attacker-controlled account (or vice versa takeover).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Link requires authenticated session on target account + verified-email confirmation, or email-change verification before login allowed.
-  - Sources: <https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md> · <https://workos.com/blog/what-is-account-takeover>
-- Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Avoid requiring periodic password changes; instead, encourage users to pick stro”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- For example, appending a new account at the end of a password file may allow an attacker to bypass authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when appending a new account line to the password file does not create a working login or when the file is integrity-protected and appends are rejected. Settle it by appending a test account and attempting authentication with its password; if login fails or the file is unchanged, the bypass is not possible.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- If the relying party, Microsoft Entra ID for instance, trusts the identity provider’s MFA claims, the forged response bypasses MFA and survives a password change on the impersonated object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the relying party requires its own MFA step in addition to the identity provider's MFA claim, so the forged response alone does not authenticate. Settle it by presenting a forged MFA-asserting response to the relying party; if it prompts for MFA or denies access despite the trust, the bypass does not hold.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In return, the response time will be different for the same error, allowing the ”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Incorrectly implemented error messages in the case of authentication functionali”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Regarding the user enumeration itself, protection against brute-force attacks is”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-- Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Screening passwords against blocklists helps prevent users from selecting passwo”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://netlas.io/blog/weaponized_rmm/>
-- Some applications decide 2FA authentication success from the HTTP status code of the verification request, so a verification that returns a non-success status can still leave the client treating the second factor as passed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Changing or suppressing the status code of the verification response does not change client state, which follows a server-set authenticated session flag instead.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md>
-- The application may return a different HTTP Error code depending on the authentication attempt response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The application may return a different HTTP Error code depending on the authenti”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- The msDS-KeyCredentialLink attribute, introduced with the Windows Server 2016 Domain Functional Level to support passwordless authentication including Windows Hello for Business, accepts key credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when adding a key credential to msDS-KeyCredentialLink for an object does not allow authentication as that object, or when the attribute is not present on the target object. Settle it by writing a test key credential with proper permissions and attempting certificate authentication; if the logon is rejected, the shadow-credential write is blocked.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The objective is to prevent the creation of a discrepancy factor , allowing an a”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- The password reset response body is worth inspecting for a reset link, token or OTP, because a token handed back in the response is directly replayable instead of only being mailed to the account owner.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The reset response carries no link, token or OTP, and the reset step stays gated on out-of-band delivery to the registered mailbox.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md>
-- Victim granted backup-factor option during login despite passkey enrollment; relayed backup code yields authenticated session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Passkey-only policy: backup factor alone never creates session, or step-up to passkey is mandatory for sensitive actions.
-  - Sources: <https://pushsecurity.com/blog/mfa-downgrade-attacks> · <https://workos.com/blog/what-is-account-takeover> · <https://www.bleepingcomputer.com/news/security/how-attackers-are-still-phishing-phishing-resistant-authentication/>
-- When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the lockout design does not lock out other users' accounts on repeated failures - for example when lockout is keyed to source IP, includes CAPTCHA, or allows forgotten-password login while locked. Settle it by triggering failures against one account from one source and checking whether other accounts are affected; if legitimate users' accounts are not locked, the DoS vector is absent.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While UAF focuses on passwordless authentication, U2F allows the addition of a s”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
-- While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While the program properly exits if authentication fails, it does not ensure tha”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
-- While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While this technique can prevent the user from having to type a password (thus p”) does not occur under a test that isolates that control.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
-
-## Tests
-
-- A mismatch between the character encoding a browser uses to transmit a credential and the encoding the server uses to compare it is a candidate authentication bypass that must be probed with encoded variants of a known-bad password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It is not a bypass if the application normalises the credential to a canonical encoding before hashing or comparing, or if it rejects malformed byte sequences outright, or if the endpoint no longer accepts the legacy scheme. Establish the negative control first - a correctly-encoded known-bad password must fail - and only then attribute any success to the encoding difference, since a variant that succeeds for the wrong reason (a different account, a cached response) would otherwise produce a false finding.
-  - Sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>
-- Default password authentication is proved by logging in with a factory default password and receiving an authenticated session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the default password is rejected and the account requires a changed password before any session.
-  - Sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/authentication>
-- To decide this case, observe: So the detection rule is: a device code flow is a phishing signal, an account-takeover signal, or a sanctioned test; it becomes a bypass finding only when a token minted under one authorization context is accepted by an endpoint that declares a different one.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authn.bypass.device_code_grant_accepted_by_a_non_intended_endpoint) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2242> · <https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover>
-- To decide this case, observe: What refutes the finding is the case where the pre-login variable is cosmetic (a theme, a locale, a cart id that is re-keyed to the authenticated user) and the post-login session resolves solely from the credential that was just presented.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authn.fp_rule.preauth_session_variable_is_not_bypass) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Where a target enforces a weak password policy, the absence of login throttling can be proven by registering a throwaway account with a very weak password and then issuing unlimited login attempts against it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The login endpoint applies account lockout, login throttling or a challenge after a small number of attempts, so the extra attempts never reach password checking.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md>
-
-## Validation bar (how to prove it)
-
... (truncated)
```

## 2026-12-06 02:03 — 34 diff lines
- items: 8 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 8 items, 4 supported, 0 FP rules, 0 chains
+> evidence: 8 items, 6 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
@@ -25,15 +25,21 @@
 
 ## Techniques (what to change)
 
+- Credential Stuffing at Scale  _(merged 1 duplicate row(s))_
+  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
 - JWT Algorithm Confusion (none, HS256/RS256)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/> · <https://github.com/ticarpi/jwt_tool> · <local://tool_output>
 - MFA Bypass via SMS Interception (SIM Swapping, SS7)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://owasp.org/www-community/attacks/SMS_Interception> · <https://www.nist.gov/publications/draft-nist-special-publication-800-63-3-digital-identity-guidelines> · <local://tool_output>
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://owasp.org/www-community/attacks/SMS_Interception> · <https://www.nist.gov/publications/draft-nist-special-publication-800-63-3-digital-identity-guidelines>
 - MFA Bypass via TOTP Phishing (Evilginx2, Modlishka)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://github.com/drk1wi/Modlishka> · <https://github.com/kgretzky/evilginx2> · <local://tool_output>
+- Password Spraying Against Active Directory  _(merged 1 duplicate row(s))_
+  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
+  - Sources: <https://github.com/ROPnOP/kerbrute> · <https://owasp.org/www-community/attacks/Password_Spraying_Attack> · <https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8>
 - Session Fixation - Pre-set Session Identifier  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_fixation> · <local://tool_output>
```

## 2026-12-06 02:04 — 30 diff lines
- items: 8 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 8 items, 6 supported, 0 FP rules, 0 chains
+> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
@@ -37,12 +37,18 @@
 - MFA Bypass via TOTP Phishing (Evilginx2, Modlishka)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://github.com/drk1wi/Modlishka> · <https://github.com/kgretzky/evilginx2> · <local://tool_output>
+- OAuth 2.0 PKCE Bypass and Authorization Code Interception  _(merged 1 duplicate row(s))_
+  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2> · <https://datatracker.ietf.org/doc/html/rfc7636> · <https://owasp.org/www-community/attacks/OAuth_2.0_Authorization_Code_Grant>
 - Password Spraying Against Active Directory  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://github.com/ROPnOP/kerbrute> · <https://owasp.org/www-community/attacks/Password_Spraying_Attack> · <https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8>
 - Session Fixation - Pre-set Session Identifier  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_fixation> · <local://tool_output>
+- Session Hijacking - Cookie Theft and Replay  _(merged 1 duplicate row(s))_
+  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_hijacking_attack> · <local://tool_output>
 
 
 ## Hunt procedure
```

## 2026-12-06 02:08 — 33 diff lines
- items: 8 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -25,30 +25,9 @@
 
 ## Techniques (what to change)
 
-- Credential Stuffing at Scale  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
-- JWT Algorithm Confusion (none, HS256/RS256)  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/> · <https://github.com/ticarpi/jwt_tool> · <local://tool_output>
 - MFA Bypass via SMS Interception (SIM Swapping, SS7)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://owasp.org/www-community/attacks/SMS_Interception> · <https://www.nist.gov/publications/draft-nist-special-publication-800-63-3-digital-identity-guidelines>
-- MFA Bypass via TOTP Phishing (Evilginx2, Modlishka)  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://github.com/drk1wi/Modlishka> · <https://github.com/kgretzky/evilginx2> · <local://tool_output>
-- OAuth 2.0 PKCE Bypass and Authorization Code Interception  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2> · <https://datatracker.ietf.org/doc/html/rfc7636> · <https://owasp.org/www-community/attacks/OAuth_2.0_Authorization_Code_Grant>
-- Password Spraying Against Active Directory  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://github.com/ROPnOP/kerbrute> · <https://owasp.org/www-community/attacks/Password_Spraying_Attack> · <https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8>
-- Session Fixation - Pre-set Session Identifier  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_fixation> · <local://tool_output>
-- Session Hijacking - Cookie Theft and Replay  _(merged 1 duplicate row(s))_
-  - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_hijacking_attack> · <local://tool_output>
 
 
 ## Hunt procedure
```

## 2026-12-06 03:13 — 11 diff lines
- items: 8 (supported 7), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 8 items, 8 supported, 0 FP rules, 0 chains
+> evidence: 8 items, 7 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
```

## 2026-12-06 09:44 — 21 diff lines
- items: 9 (supported 9), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 8 items, 7 supported, 0 FP rules, 0 chains
+> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
@@ -28,6 +28,9 @@
 - MFA Bypass via SMS Interception (SIM Swapping, SS7)  _(merged 1 duplicate row(s))_
   - **Disproof:** MFA, rate limiting, account lockout, secure password reset, session management
   - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://owasp.org/www-community/attacks/SMS_Interception> · <https://www.nist.gov/publications/draft-nist-special-publication-800-63-3-digital-identity-guidelines>
+- SMS-based MFA is vulnerable to SIM swapping and SS7 interception attacks  _(merged 1 duplicate row(s))_
+  - **Disproof:** FIDO2/WebAuthn hardware keys, TOTP authenticator apps, push-based MFA, no SMS fallback
+  - Sources: <local://fido2-webauthn> · <local://nist-800-63-3> · <local://owasp-sms-interception>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:56 — 11 diff lines
- items: 9 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
+> evidence: 9 items, 8 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
```

## 2026-12-06 15:42 — 11 diff lines
- items: 9 (supported 9), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- authn@current
+++ authn@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `identity` · CWE 287 · OWASP A07:2021
-> evidence: 9 items, 8 supported, 0 FP rules, 0 chains
+> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 The mechanism that establishes identity can be bypassed, reused, or subverted end to end.
```
