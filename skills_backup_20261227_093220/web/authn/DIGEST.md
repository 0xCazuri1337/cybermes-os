<!-- GENERATED from db/wks.db — do not edit -->
# Authentication Failures

> surface: `identity` · CWE: 287 · OWASP: A07:2021
> maturity: **mature** — 62 items, 56 supported, 8 FP rules, 1 chains

The mechanism that establishes identity can be bypassed, reused, or subverted end to end.

**Aliases:** authentication bypass, weak login, password reset flaw, mfa bypass, account takeover

## Prerequisite

- **SAML assertions fail to verify when the service provider and identity provider disagree on XML canonicalization, because the hashed byte representation of the same logical content then differs.**  
  `high_confidence` · score 0.833 · disproved by: If an unmodified assertion from the same identity provider validates reliably, canonicalization disagreement is not the cause of the observed failure.
  sources: <https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/>

## Signal

- **A JSON response body that states whether 2FA authentication succeeded is the field to manipulate, because the client-visible success value is what the 2FA check may be read from.**  
  `high_confidence` · score 0.8515 · disproved by: Editing the success field in the 2FA response body leaves the session unauthenticated because the server records the verified state independently of the returned JSON.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md>

## Technique

- **A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext.**  
  `high_confidence` · score 0.9025 · disproved by: If the trace feature is disabled in the production build or the handler requires the server's root authentication, or request-body logging redacts credential fields, then no other user's plaintext credentials are recoverable.
  sources: <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/> · <https://www.zaproxy.org/docs/alerts/10095/>
- **OAuth 2.0 PKCE Bypass and Authorization Code Interception**  
  `high_confidence` · score 0.8815 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2> · <https://datatracker.ietf.org/doc/html/rfc7636> · <local://tool_output>
- **Session Hijacking - Cookie Theft and Replay**  
  `high_confidence` · score 0.8815 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_hijacking_attack> · <local://tool_output>
- **The password reset response body is worth inspecting for a reset link, token or OTP, because a token handed back in the response is directly replayable instead of only being mailed to the account owner.**  
  `high_confidence` · score 0.879 · disproved by: The reset response carries no link, token or OTP, and the reset step stays gated on out-of-band delivery to the registered mailbox.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md>
- **JWT Algorithm Confusion (none, HS256/RS256)**  
  `high_confidence` · score 0.854 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/> · <https://github.com/ticarpi/jwt_tool> · <local://tool_output>
- **Session Fixation - Pre-set Session Identifier**  
  `high_confidence` · score 0.854 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Session_fixation> · <local://tool_output>
- **Some applications decide 2FA authentication success from the HTTP status code of the verification request, so a verification that returns a non-success status can still leave the client treating the second factor as passed.**  
  `high_confidence` · score 0.8515 · disproved by: Changing or suppressing the status code of the verification response does not change client state, which follows a server-set authenticated session flag instead.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md>
- **MFA Bypass via SMS Interception (SIM Swapping, SS7)**  
  `high_confidence` · score 0.838 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <local://tool_output>
- **If the relying party, Microsoft Entra ID for instance, trusts the identity provider’s MFA claims, the forged response bypasses MFA and survives a password change on the impersonated object.**  
  `high_confidence` · score 0.8155 · disproved by: Refuted when the relying party requires its own MFA step in addition to the identity provider's MFA claim, so the forged response alone does not authenticate. Settle it by presenting a forged MFA-asserting response to the relying party; if it prompts for MFA or denies access despite the trust, the bypass does not hold.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Credential Stuffing at Scale**  
  `high_confidence` · score 0.806 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://owasp.org/www-community/attacks/Credential_stuffing> · <local://tool_output>
- **Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Alternatively, a single sign-on solution may authenticate the user and allow the”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
- **Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Incorrectly implemented error messages in the case of authentication functionali”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
- **While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While UAF focuses on passwordless authentication, U2F allows the addition of a s”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
- **A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A feature of more advanced applications is the ability to require different auth”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
- **The application may return a different HTTP Error code depending on the authentication attempt response.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The application may return a different HTTP Error code depending on the authenti”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
- **Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Additionally, if the client is behind an enterprise proxy that performs SSL/TLS ”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
- **Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Regarding the user enumeration itself, protection against brute-force attacks is”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
- **In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In return, the response time will be different for the same error, allowing the ”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
- **MFA Bypass via TOTP Phishing (Evilginx2, Modlishka)**  
  `high_confidence` · score 0.799 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://github.com/drk1wi/Modlishka> · <https://github.com/kgretzky/evilginx2> · <local://tool_output>
- **Password Spraying Against Active Directory**  
  `high_confidence` · score 0.799 · disproved by: MFA, rate limiting, account lockout, secure password reset, session management
  sources: <https://github.com/ROPnOP/kerbrute> · <https://owasp.org/www-community/attacks/Password_Spraying_Attack> · <local://tool_output>
- **Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Screening passwords against blocklists helps prevent users from selecting passwo”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://netlas.io/blog/weaponized_rmm/>
- **For example, appending a new account at the end of a password file may allow an attacker to bypass authentication.**  
  `high_confidence` · score 0.778 · disproved by: Refuted when appending a new account line to the password file does not create a working login or when the file is integrity-protected and appends are rejected. Settle it by appending a test account and attempting authentication with its password; if login fails or the file is unchanged, the bypass is not possible.
  sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
- **Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Avoid requiring periodic password changes; instead, encourage users to pick stro”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
- **While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While this technique can prevent the user from having to type a password (thus p”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/>
- **The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The objective is to prevent the creation of a discrepancy factor , allowing an a”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://netlas.io/blog/weaponized_rmm/>
- **The msDS-KeyCredentialLink attribute, introduced with the Windows Server 2016 Domain Functional Level to support passwordless authentication including Windows Hello for Business, accepts key credentials.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when adding a key credential to msDS-KeyCredentialLink for an object does not allow authentication as that object, or when the attribute is not present on the target object. Settle it by writing a test key credential with proper permissions and attempting certificate authentication; if the logon is rejected, the shadow-credential write is blocked.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when the lockout design does not lock out other users' accounts on repeated failures - for example when lockout is keyed to source IP, includes CAPTCHA, or allows forgotten-password login while locked. Settle it by triggering failures against one account from one source and checking whether other accounts are affected; if legitimate users' accounts are not locked, the DoS vector is absent.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
- **While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user.**  
  `high_confidence` · score 0.77 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While the program properly exits if authentication fails, it does not ensure tha”) does not occur under a test that isolates that control.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **Attacker registers/links attacker IdP account to victim email; victim later sign-in lands in attacker-controlled account (or vice versa takeover).**  
  `high_confidence` · score 0.7375 · disproved by: Link requires authenticated session on target account + verified-email confirmation, or email-change verification before login allowed.
  sources: <https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md> · <https://workos.com/blog/what-is-account-takeover>
- **App token obtained via user consent accepted by M365/Google API after password change.**  
  `high_confidence` · score 0.7285 · disproved by: Revocation kills refresh token on password/MFA reset; enterprise consent requires admin approval, user cannot grant.
  sources: <https://abnormal.ai/blog/how-threat-actors-evade-phish-resistant-security> · <https://pushsecurity.com/blog/mfa-downgrade-attacks> · <https://secportal.io/vulnerabilities/mfa-bypass>
- **Victim granted backup-factor option during login despite passkey enrollment; relayed backup code yields authenticated session.**  
  `high_confidence` · score 0.7285 · disproved by: Passkey-only policy: backup factor alone never creates session, or step-up to passkey is mandatory for sensitive actions.
  sources: <https://pushsecurity.com/blog/mfa-downgrade-attacks> · <https://workos.com/blog/what-is-account-takeover> · <https://www.bleepingcomputer.com/news/security/how-attackers-are-still-phishing-phishing-resistant-authentication/>

## Test

- **A mismatch between the character encoding a browser uses to transmit a credential and the encoding the server uses to compare it is a candidate authentication bypass that must be probed with encoded variants of a known-bad password.**  
  `high_confidence` · score 0.948 · disproved by: It is not a bypass if the application normalises the credential to a canonical encoding before hashing or comparing, or if it rejects malformed byte sequences outright, or if the endpoint no longer accepts the legacy scheme. Establish the negative control first - a correctly-encoded known-bad password must fail - and only then attribute any success to the encoding difference, since a variant that succeeds for the wrong reason (a different account, a cached response) would otherwise produce a false finding.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>
- **To decide this case, observe: So the detection rule is: a device code flow is a phishing signal, an account-takeover signal, or a sanctioned test; it becomes a bypass finding only when a token minted under one authorization context is accepted by an endpoint that declares a different one.**  
  `high_confidence` · score 0.9365 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authn.bypass.device_code_grant_accepted_by_a_non_intended_endpoint) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2242> · <https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover>
- **Default password authentication is proved by logging in with a factory default password and receiving an authenticated session.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the default password is rejected and the account requires a changed password before any session.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/authentication>
- **To decide this case, observe: What refutes the finding is the case where the pre-login variable is cosmetic (a theme, a locale, a cart id that is re-keyed to the authenticated user) and the post-login session resolves solely from the credential that was just presented.**  
  `high_confidence` · score 0.869 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (authn.fp_rule.preauth_session_variable_is_not_bypass) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Where a target enforces a weak password policy, the absence of login throttling can be proven by registering a throwaway account with a very weak password and then issuing unlimited login attempts against it.**  
  `high_confidence` · score 0.824 · disproved by: The login endpoint applies account lockout, login throttling or a challenge after a small number of attempts, so the extra attempts never reach password checking.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md>

## Validation

- **A session-puzzling candidate is confirmed only when a pre-authentication session variable, set before credentials are supplied, still determines the authenticated identity or an authorization decision after login.**  
  `high_confidence` · score 0.94 · disproved by: Refuted when the post-login session resolves to the principal whose credentials were just presented, the mutated variable is overwritten rather than merged at the authentication transition, and the authorization-gated action denied in the baseline remains denied; a session value that cannot survive authentication cannot produce an authority differential.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/authentication> · <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations>
- **An authentication bypass is proven by the credential-free second session carrying the victim's privileges, not by a 200 status, a redirect to a dashboard, or the absence of a login prompt on a single request.**  
  `high_confidence` · score 0.9365 · disproved by: It is not a bypass if the second session carries a different identity, or if the data returned is identical for every anonymous caller (a public or cached shell), or if the privileged resource re-checks the session server-side and returns 401 or 403 on the fresh jar. Also watch for a pre-seeded anonymous session cookie that the server treats as a guest with no privileges - that is a normal unauthenticated path, not an identity claim the product failed to check.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/authentication> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>
- **The canonical proof is a login query in which the username predicate is a real record and the password predicate is $ne with an empty value, because a successful login then demonstrates that the server-side filter's boolean logic was attacker-shaped rather than merely loose.**  
  `high_confidence` · score 0.893 · disproved by: It is not exploitable if the application performs the credential check outside the database - a fetch-then-compare in application code, or an LDAP/AD bind - so the filter never encodes the password condition. It also fails if the account has no password field at all, in which case $ne matches every user rather than confirming anything about this one, and the returned identity must be verified before the claim is made.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://portswigger.net/web-security/nosql-injection>

## Fp Rule

- **A differential response between a known-nonexistent username and a known-existing username with a wrong password is only username enumeration if the difference is observable by an unauthenticated party, so a difference visible solely in server-side logs does not support the finding.**  
  `high_confidence` · score 0.9065 · disproved by: It is a real enumeration channel if the two responses differ observably to the unauthenticated requester - a different status, a distinguishable body, a materially different response time after averaging, or a redirect difference. Note also that some differentials are legitimate: RFC 7235 describes 401 responses that carry a possibly new challenge, and browsers handling cross-origin images no longer trigger authentication dialogs, so a differential that depends on browser behaviour is not a server-side enumeration primitive.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>
- **A 403 returned after credentials are accepted is the specified response for valid-but-insufficient credentials and must not be filed as broken authentication, because authentication succeeded and authorization refused.**  
  `high_confidence` · score 0.8355 · disproved by: It IS an authentication defect if the 403 is returned in place of a 401 when the credentials themselves are wrong or absent, because the client is then never invited to supply them and legitimate users are locked out - or if the application reveals the 403 only after it has already established a session, meaning the session was granted and then the response shape confused the test. Distinguish by whether any correct credential for that user can obtain access, not by the status code alone.
  sources: <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>
- **An OAuth device authorization grant that the resource owner completes in person at the verification endpoint the provider printed is the intended flow and is not an authentication bypass, because the grant is authorized by the account holder rather than captured from them.**  
  `high_confidence` · score 0.8055 · disproved by: Refuted when the verification endpoint the grant was completed at is the identity provider's own published URI, and the account that approved is the account whose token was issued; where the approving human is the resource owner acting deliberately, no identity was claimed that the claimant could not already prove.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/oauth>
- **A session variable populated before login that carries no privilege and is discarded at authentication is session-puzzling surface, not an authentication bypass, and is only a bypass once the pre-login value determines an authenticated identity.**  
  `high_confidence` · score 0.8055 · disproved by: Refuted when the session variable observed before authentication is never read on any post-login code path, or when the post-login session resolves exclusively from the credential just presented and the edited pre-login value is overwritten rather than merged; a token that carries no principal and confers no authority cannot be an authentication bypass.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>

## Evidence

- **A convincing observation for this class is: That pair is what a triager needs and what a status code cannot supply.**  
  `high_confidence` · score 0.854 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authn.validation.prove_broken_authn_with_a_second_session_not_with_a_redirect_status) states the full boundary.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/authentication> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>
- **A convincing observation for this class is: The weakness requires the product to fail to prove an identity claim; a timing or message difference that the response body and status do not expose is a hardening observation, not a demonstrable enumeration channel.**  
  `high_confidence` · score 0.8515 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (authn.fp_rule.two_different_responses_to_two_different_credentials_is_not_username_enumeration) states the full boundary.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication>

## Variant

- **An authentication variant lets attackers gain access to sensitive data and functionality, because the authentication check can be bypassed or weakened.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when unauthenticated access is denied and differs from the authenticated baseline, so the variant did not grant access. The distinguishing check is the unauthenticated result versus the baseline.
  sources: <https://portswigger.net/web-security/authentication> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **A password transmission variant requires passwords only over TLS, because sending passwords over unencrypted transport exposes them.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when plain HTTP login is blocked and the result matches the blocked control, so passwords required TLS. The distinguishing check is the plain login result versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **An authentication variant guesses passwords at scale, so a login endpoint that does not throttle repeated requests allows an attacker to brute-force a weak password and enter another user's account.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the burst is throttled or locked out and no guessed password authenticates, showing brute force is prevented.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://portswigger.net/web-security/authentication>
- **A SAML relying party that validates a signature without pinning which element the signature must cover is vulnerable to XML signature wrapping, where a forged unsigned assertion is supplied alongside a legitimately signed one.**  
  `high_confidence` · score 0.8475 · disproved by: If the relying party rejects any document whose signature does not cover the assertion it consumes, and a wrapped variant yields no session, wrapping is not present.
  sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://developer.okta.com/docs/concepts/saml/>

## Bypass

- **An OAuth device authorization grant completed by a user is a legitimate authorization flow unless the resulting token is accepted by an endpoint that was never meant to honour that provisioner, which is the actual bypass condition.**  
  `high_confidence` · score 0.8815 · disproved by: Every token issued by the device authorization flow is rejected by endpoints configured for a different provisioner, and acceptance is limited to the endpoints that declare that provisioner, showing no endpoint-scope mismatch exists.
  sources: <https://cwe.mitre.org/data/definitions/287.html> · <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2242> · <https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover>
- **Where several parties are hosted under one canonical root URI and separated only by an HTTP Basic realm, a credential accepted for one path is reusable at every other path on that origin, so the protection boundary is the origin rather than the resource.**  
  `high_confidence` · score 0.863 · disproved by: It does not apply where the schemes in use bind the credential to a narrower scope - cookie sessions scoped to a path, a scheme with per-resource tokens, or separate host names or ports per party, which is exactly the mitigation the RFC names. Verify the deployment's actual realm values and host layout before reporting; a site that already separates parties by hostname is not exposed to this, and cookie-based applications do not send a reusable Authorization header at all.
  sources: <https://www.rfc-editor.org/rfc/rfc7235.html> · <https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html>
- **An unauthenticated bind carrying a name but no password resolves to an anonymous authorization association, so it is an authentication bypass exactly when the application treats an anonymous-but-successful bind as an authenticated user.**  
  `high_confidence` · score 0.838 · disproved by: It is NOT a bypass when the application checks the bind DN it obtained back and rejects the empty or anonymous case, or when the directory is configured to require authentication; it IS a bypass when the application only inspects the bind result code and proceeds, because the connection is then authorised as anonymous.
  sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>

## Chain Link

- **An OAuth login flow that omits the state parameter does not yield account takeover on its own but binds the victim to the attacker's identity through login CSRF, and it is the account binding rather than the token theft that carries the chain.**  
  `high_confidence` · score 0.839 · disproved by: Refuted when the client compares the returned state against the value it stored at initiation and rejects a mismatch, or when the site offers a non-OAuth login path the attacker cannot reach; without an unbound callback or a lax redirect_uri there is no login CSRF primitive to chain.
  sources: <https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations> · <https://portswigger.net/web-security/oauth>

## Auth-Bypass

- **LDAP login filters can be bypassed with an always-true filter by injecting into the uid/password comparison, impersonating the first user in the directory.**  
  `high_confidence` · score 0.795 · disproved by: A bare metacharacter such as a lone ) or * is not enough by itself: reliable bypass depends on syntactically balancing the surrounding filter with carefully ordered operators, and it fails when the query is constructed through parameterized APIs or a context-aware encoder.
  sources: <https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/06-LDAP_Injection> · <https://portswigger.net/kb/issues/00100500_ldap-injection> · <https://xygeni.io/iw/sscs-glossary/what-is-ldap-injection/>

## False-positive rules

- **Hypothesis:** A session variable set before login and carried into the authenticated session makes the pre-login identity authoritative, so editing it yields an authentication bypass.
  - **Invalidated by:** The mutated variable is overwritten at the authentication transition rather than merged, so both sessions resolve to the credential just presented and the gated action stays denied; the variable was a locale or theme value with no authority.
  - **Rule:** A pre-auth session variable is an authentication bypass only when it survives the login transition with authority: prove the post-login session resolves to a principal you did not authenticate as, or that an authorization-gated action newly succeeds. Presence and editability are not privilege.

- **Hypothesis:** No rate limiting was observed on verification endpoints, therefore account enumeration is possible
  - **Invalidated by:** The credential-issuing endpoints on the in-scope hosts return not found; the real authentication flow lives on a host outside the authorised scope. With no in-scope endpoint performing the check, the absence of throttling there is a fact about scope, not a missing control
  - **Rule:** Absence of rate limiting is only measurable where the operation happens. If the authenticating endpoint is out of scope or unreachable, you have not shown a missing control - you have shown you could not test. Say that instead of reporting the absence

- **Hypothesis:** A 403 returned after credentials are accepted is the specified response for valid-but-insufficient credentials and must not be filed as broken authentication, because authentication succeeded and authorization refused.
  - **Invalidated by:** It IS an authentication defect if the 403 is returned in place of a 401 when the credentials themselves are wrong or absent, because the client is then never invited to supply them and legitimate users are locked out - or if the application reveals the 403 only after it has already established a session, meaning the session was granted and then the response shape confused the test. Distinguish by whether any correct credential for that user can obtain access, not by the status code alone.
  - **Rule:** A 403 returned after credentials are accepted is the specified response for valid-but-insufficient credentials and must not be filed as broken authentication, because authentication succeeded and authorization refused.

- **Hypothesis:** An OAuth device authorization grant that the resource owner completes in person at the verification endpoint the provider printed is the intended flow and is not an authentication bypass, because the grant is authorized by the account holder rather than captured from them.
  - **Invalidated by:** Refuted when the verification endpoint the grant was completed at is the identity provider's own published URI, and the account that approved is the account whose token was issued; where the approving human is the resource owner acting deliberately, no identity was claimed that the claimant could not already prove.
  - **Rule:** An OAuth device authorization grant that the resource owner completes in person at the verification endpoint the provider printed is the intended flow and is not an authentication bypass, because the grant is authorized by the account holder rather than captured from them.

## Related classes (via chains)

- `oauth` OAuth 2.0 / OIDC Misconfiguration (3 chains)
