# Methodology — Authentication Failures

> Derived from 56 verified items. Regenerate with `python -m wks.methodgen --class authn --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** The mechanism that establishes identity can be bypassed, reused, or subverted end to end.

**References.** CWE-287 · A07:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**SAML assertions fail to verify when the service provider and identity provider disagree on XML canonicalization, because the hashed byte representation of the same logical content then differs.**

Canonicalization turns a document into a stable byte sequence so a hash over signed content is reproducible. When the two parties normalize differently, identical logical content produces different bytes, the digest does not match, and authentication fails. For a hunter this matters because an assertion that will not validate may be an interoperability defect rather than an attack surface, and filing it as a signature-bypass candidate wastes a cycle. The diagnostic is whether the failure is consistent across every request and whether an unmutated assertion from the same provider also fails.

- *Disproof:* If an unmodified assertion from the same identity provider validates reliably, canonicalization disagreement is not the cause of the observed failure.
- *Evidence:* high_confidence — [blog.trailofbits.com](https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/); [docs.oasis-open.org](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**A JSON response body that states whether 2FA authentication succeeded is the field to manipulate, because the client-visible success value is what the 2FA check may be read from.**

A JSON response body that states whether 2FA authentication succeeded is the field to manipulate, because the client-visible success value is what the 2FA check may be read from.

HackTricks reference: 2fa bypasses (https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md)

- *Disproof:* Editing the success field in the 2FA response body leaves the session unauthenticated because the server records the verified state independently of the returned JSON.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc7235.html)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext.**

Checkmarx's research team reported this against Ericsson's forecast subdomain and walked the reasoning a hunter should replicate. ASP.NET web applications that run with tracing enabled may publicly expose sensitive information; the feature lets any user view diagnostic information about a single request, and when enabled, Trace Viewer (Trace.axd) may be publicly accessible without the server's root authentication. Reconnaissance was trivial: the subdomain redirected to a Login.aspx path, identifying the platform, and among the well-known endpoints for ASP.NET, /Trace.axd is one of them. What it returns is the payload: the physical directory of the web application, printed as E:webrootsSupplyExtranet, the last requested web application files such as Supply/ChangePassword.aspx, and per-request detail including the body of POST requests. For POST requests to Login/Login.aspx the body is the username and password, and Checkmarx confirms observing credentials shown in plaintext. Their judgement is that this is a high severity issue that can lead to compromise of sensitive information and online systems, and their fix is blunt: this feature should not be enabled in production environments. The generalisable hunt is to request the known diagnostic and backup filenames on every ASP.NET host.

- *Disproof:* If the trace feature is disabled in the production build or the handler requires the server's root authentication, or request-body logging redacts credential fields, then no other user's plaintext credentials are recoverable.
- *Evidence:* high_confidence — [checkmarx.com](https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/); [zaproxy.org](https://www.zaproxy.org/docs/alerts/10095/)

**OAuth 2.0 PKCE Bypass and Authorization Code Interception**

OAuth attacks: 1) PKCE bypass - missing code_verifier validation, weak code_challenge_method (plain); 2) Redirect URI manipulation - open redirect in redirect_uri, wildcard matching; 3) Authorization code interception - via referer header, browser history, logs; 4) PKCE downgrade - forcing plain method; 5) State parameter omission - CSRF on authorization request. Tools: Custom OAuth clients, redirect URI validators. Mitigation: Strict redirect URI matching (exact), enforce S256 code_challenge_method, require state parameter, PKCE mandatory for public clients, short code lifetime.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc7636); [tool_output](local://tool_output)

**Session Hijacking - Cookie Theft and Replay**

Session hijacking vectors: 1) XSS - document.cookie exfiltration (mitigated by HttpOnly); 2) MITM - unencrypted traffic capture (mitigated by HTTPS/HSTS); 3) Sidejacking - Firesheep-style on open WiFi; 4) Malware - cookie stealers (RedLine, Raccoon); 5) Session prediction - weak session ID entropy. Tools: Burp Suite, Firesheep, cookie stealer malware. Detection: Impossible travel, concurrent sessions, user agent/IP mismatch. Mitigation: HttpOnly/Secure/SameSite cookies, short session TTL, rotation on privilege change, device fingerprinting, concurrent session limits.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html); [owasp.org](https://owasp.org/www-community/attacks/Session_hijacking_attack); [tool_output](local://tool_output)

**The password reset response body is worth inspecting for a reset link, token or OTP, because a token handed back in the response is directly replayable instead of only being mailed to the account owner.**

The password reset response body is worth inspecting for a reset link, token or OTP, because a token handed back in the response is directly replayable instead of only being mailed to the account owner.

HackTricks reference: account takeovers methods (https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md)

- *Disproof:* The reset response carries no link, token or OTP, and the reset step stays gated on out-of-band delivery to the registered mailbox.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc7235.html)

**JWT Algorithm Confusion (none, HS256/RS256)**

JWT vulnerabilities: 1) 'none' algorithm - server accepts unsigned tokens; 2) Algorithm confusion - RS256 public key used as HS256 secret; 3) Key confusion - JWKS endpoint manipulation; 4) Kid header injection - path traversal in key lookup; 5) Weak secrets - brute-forced HS256 keys. Tools: jwt_tool, jwt_hack, custom scripts. Detection: Algorithm in token header differs from expected. Mitigation: Enforce algorithm allowlist (RS256/ES256 only), never accept 'none', validate kid against allowlist, use strong secrets, rotate keys.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [auth0.com](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/); [github.com](https://github.com/ticarpi/jwt_tool); [tool_output](local://tool_output)

**Session Fixation - Pre-set Session Identifier**

Session fixation: 1) Attacker obtains valid session ID from target application; 2) Forces victim to use this session ID (via link, cookie injection, subdomain cookie); 3) Victim authenticates, elevating the session; 4) Attacker uses same session ID for authenticated access. Vulnerable when: application accepts session ID from URL/cookie without regeneration on login, subdomain can set parent domain cookies. Mitigation: Regenerate session ID on authentication (session_regenerate_id), use secure/HttpOnly/SameSite cookies, validate session binding to user agent/IP.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html); [owasp.org](https://owasp.org/www-community/attacks/Session_fixation); [tool_output](local://tool_output)

**Some applications decide 2FA authentication success from the HTTP status code of the verification request, so a verification that returns a non-success status can still leave the client treating the second factor as passed.**

Some applications decide 2FA authentication success from the HTTP status code of the verification request, so a verification that returns a non-success status can still leave the client treating the second factor as passed.

HackTricks reference: 2fa bypasses (https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md)

- *Disproof:* Changing or suppressing the status code of the verification response does not change client state, which follows a server-set authenticated session flag instead.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc7235.html)

**MFA Bypass via SMS Interception (SIM Swapping, SS7)**

SMS-based MFA is vulnerable to interception via: 1) SIM swapping - social engineering carrier to port victim's number; 2) SS7 attacks - exploiting Signaling System 7 to intercept SMS globally; 3) Malware on device reading SMS; 4) Malicious apps with SMS permission. Tools: Social engineering toolkits, SS7 access (typically nation-state). Impact: Full account takeover despite MFA. Mitigation: Use authenticator apps (TOTP), hardware keys (FIDO2/WebAuthn), push notifications instead of SMS.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [pages.nist.gov](https://pages.nist.gov/800-63-3/sp800-63b.html); [tool_output](local://tool_output)

**If the relying party, Microsoft Entra ID for instance, trusts the identity provider’s MFA claims, the forged response bypasses MFA and survives a password change on the impersonated object.**

alicious actor who obtains that key forges responses and reaches the services for which AD FS acts as identity provider. The technique requires three elements: the token signing certificate and its private key, the Distributed Key Manager, DKM (29), master key held in AD DS and needed to decrypt the certificate, and the list of services concerned. 

 The effect reaches beyond the internal estate. If the relying party, Microsoft Entra ID for instance, trusts the identity provider’s MFA claims, the forged response bypasses MFA and survives a password change on the impersonated object. The technique was used in the supply chain compromise involving SolarWinds in 2019 and has been used since. The guidance notes that a relying party can be configured to require MFA even in the presence of an identity provider claim, which closes that door. 

 
 
 
 Event Source Signal 
 
 
 70 AD FS servers Certificate private key exported, the first step of the technique 
 307 AD FS servers Fede

- *Disproof:* Refuted when the relying party requires its own MFA step in addition to the identity provider's MFA claim, so the forged response alone does not authenticate. Settle it by presenting a forged MFA-asserting response to the relying party; if it prompts for MFA or denies access despite the trust, the bypass does not hold.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-powerview); [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [securelist.com](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)

**Credential Stuffing at Scale**

Credential stuffing leverages billions of credentials from prior breaches (Collections #1-5, COMB, etc.). Modern tooling (Sentry MBA, SNIPR, OpenBullet) enables distributed attacks with CAPTCHA bypass, header rotation, and residential proxy integration. Detection evasion includes rate limit distribution across IP ranges, JA3 fingerprint randomization, and behavioral mimicry. Mitigation requires MFA, device fingerprinting, and credential screening against known breaches (HIBP API).

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [owasp.org](https://owasp.org/www-community/attacks/Credential_stuffing); [tool_output](local://tool_output)

**Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.**

require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint). 
 For example, an application may require MFA for the first login from a particular device but not for subsequent logins from that device. Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page. 
 Another option is the opposite approach where an application allows low risk access with just something that identifies the device (e.g., a specific mobile device fingerprint, a persistent cookie and browser fingerprint, etc. from the previous IP address) and then gradually requires stronger authentication for more sensitive operations. An example might be to allow someone to trigger something

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Alternatively, a single sign-on solution may authenticate the user and allow the”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration.**

ing it), it is still considered a good idea to consider using both a password and TLS client authentication combined. 
 Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy. 
 For more information, see: Client-authenticated TLS handshake 
 Authentication and Error Messages ¶ 
 Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration. An application should respond (both HTTP and HTML) in a generic manner. 
 Authentication Responses ¶ 
 Using any of the authentication mechanisms (login, password reset, or password recovery), an application must respond with a generic error message regardless of whether: 
 
 The user ID or password was incorrect. 
 The account does not exist. 
 The account is locked or disabled. 
 
 The account

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Incorrectly implemented error messages in the case of authentication functionali”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/)

**While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.**

s an often preferred method for single sign-on implementations whenever enterprise federation is required for web services and web applications. 
 See also: SAML Security Cheat Sheet 
 FIDO ¶ 
 The Fast Identity Online (FIDO) Alliance has created two protocols to facilitate online authentication: the Universal Authentication Framework (UAF) protocol and the Universal Second Factor (U2F) protocol. While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication. Both protocols are based on a public key cryptography challenge-response model. 
 UAF takes advantage of existing security technologies present on devices for authentication including fingerprint sensors, cameras (face biometrics), microphones (voice biometrics), Trusted Execution Environments (TEEs), Secure Elements (SEs), and others. The protocol is designed to plug these device capabilities in

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While UAF focuses on passwordless authentication, U2F allows the addition of a s”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).**

nly email . This method carries risks and requires user vigilance. 
 
 
 Regular social engineering training is crucial. System administrators and help desk staff should be trained to follow the prescribed process and recognize and respond to social engineering attacks. Refer to CISA's "Avoiding Social Engineering and Phishing Attacks" for guidance. 
 
 
 Adaptive or Risk Based Authentication ¶ 
 A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint). 
 For example, an application may require MFA for the first login from a particular device but not for subsequent logins from that device. Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page. 
 Another option is the opposite approach where an application allows low r

- *Disproof:* Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A feature of more advanced applications is the ability to require different auth”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/)

**The application may return a different HTTP Error code depending on the authentication attempt response.**

orrect response example: 
 
 "If that email address is in our database, we will send you an email to reset your password." 
 
 Account creation ¶ 
 Incorrect response examples: 
 
 "This user ID is already in use." 
 "Welcome! You have signed up successfully." 
 
 Correct response example: 
 
 "A link to activate your account has been emailed to the address provided." 
 
 Error Codes and URLs ¶ 
 The application may return a different HTTP Error code depending on the authentication attempt response. It may respond with a 200 for a positive result and a 403 for a negative result. Even though a generic error page is shown to a user, the HTTP response code may differ which can leak information about whether the account is valid or not. 
 Error disclosure can also be used as a discrepancy factor, consult the error handling cheat sheet regarding the global handling of different errors in an appli

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The application may return a different HTTP Error code depending on the authenti”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.**

and publicly available websites that will have an average user. For example, it wouldn't be a good idea to implement this for a website like Facebook. While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined. 
 Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy. 
 For more information, see: Client-authenticated TLS handshake 
 Authentication and Error Messages ¶ 
 Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration. An application should respond (both HTTP and HTML) in a generic manner. 
 Authentication Responses ¶ 
 Using any of the authentication mechanisms

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Additionally, if the client is behind an enterprise proxy that performs SSL/TLS ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale.**

and might after several retries, leave the application because of its complexity. The decision to return a generic error message can be determined based on the criticality of the application and its data. For example, for critical applications, the team can decide that under the failure scenario, a user will always be redirected to the support page and a generic error message will be returned. 
 Regarding the user enumeration itself, protection against brute-force attacks is also effective because it prevents an attacker from applying the enumeration at scale. Usage of CAPTCHA can be applied to a feature for which a generic error message cannot be returned because the user experience must be preserved. 
 Incorrect and correct response examples ¶ 
 Login ¶ 
 Incorrect response examples: 
 
 "Login for User foo: invalid password." 
 "Login failed, invalid user ID." 
 "Login failed; account disabled." 
 "Login failed; this user is not active." 
 
 Correct

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Regarding the user enumeration itself, protection against brute-force attacks is”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/)

**In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password.**

me, password_hash)
 IF NOT IS_VALID THEN
 RETURN Error("Invalid Username or Password!")
 ENDIF
ELSE
 RETURN Error("Invalid Username or Password!")
ENDIF
 
 It can be clearly seen that if the user doesn't exist, the application will directly throw an error. Otherwise, when the user exists and the password doesn't, it is apparent that there will be more processing before the application errors out. In return, the response time will be different for the same error, allowing the attacker to differentiate between a wrong username and a wrong password. 
 
 Second implementation without relying on the "quick exit" approach: 
 
 password_hash=HASH(password)
IS_VALID=LOOKUP_CREDENTIALS_IN_STORE(username, password_hash)
IF NOT IS_VALID THEN
 RETURN Error("Invalid Username or Password!")
ENDIF
 
 This code will go through the same process no matter what the user or the password is, allowing the application to return in approximately the same respons

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In return, the response time will be different for the same error, allowing the ”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**MFA Bypass via TOTP Phishing (Evilginx2, Modlishka)**

Tools like Evilginx2, Modlishka, and Muraena act as reverse proxies between victim and legitimate site. They capture credentials, TOTP codes, and session cookies in real-time. The proxy maintains the legitimate TLS connection to the target site while presenting a phishing page to the victim. Session cookies captured allow immediate session hijacking without needing credentials again. Mitigation: FIDO2/WebAuthn (phishing-resistant), domain-bound credentials, client certificates, device attestation.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [github.com](https://github.com/kgretzky/evilginx2); [tool_output](local://tool_output)

**Password Spraying Against Active Directory**

Password spraying tries few common passwords (Password1, Welcome1, Company2024!) against many valid usernames. AD default lockout threshold is typically 5-10 failed attempts with 30-min observation window. Tools: Spray365 (O365), Kerbrute (Kerberos), Ruler (Exchange/Autodiscover), MSOLSpray (Azure AD). Critical: enumerate valid usernames first via Kerberos pre-auth (AS-REQ), LDAP bind, or O365 user enumeration. Optimal spray: 1 password per 30-60 min per account.

- *Disproof:* MFA, rate limiting, account lockout, secure password reset, session management
- *Evidence:* high_confidence — [github.com](https://github.com/ROPnOP/kerbrute); [owasp.org](https://owasp.org/www-community/attacks/Password_Spraying_Attack); [tool_output](local://tool_output)

**Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .**

trative rather than as absolute measures of password strength. 
 Attackers commonly use password guessing techniques that leverage common-password dictionaries and password lists, and may use previously compromised credentials in credential stuffing attacks. These behaviors are reflected in MITRE ATT&CK T1110 – Brute Force , including Password Guessing, Password Spraying, and Credential Stuffing. Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords . 
 
 
 Do not silently truncate passwords. The Password Storage Cheat Sheet provides further guidance on how to handle passwords that are longer than the maximum length. 
 Allow usage of all characters including unicode and whitespace. There should be no password composition rules limiting the type of characters permitted. There should be no requirement for upper or lower case or numbers or specia

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Screening passwords against blocklists helps prevent users from selecting passwo”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**For example, appending a new account at the end of a password file may allow an attacker to bypass authentication.**

e or overwrite critical files that are used to execute code, such as programs or libraries. 
 
 
 
 
 
 
 
 
 Modify Files or Directories 
 
 
 
 
 
 
 Scope: Integrity 
 
 
 
 The attacker may be able to overwrite or create critical files, such as programs, libraries, or important data. If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism. For example, appending a new account at the end of a password file may allow an attacker to bypass authentication. 
 
 
 
 
 
 
 
 
 Read Files or Directories 
 
 
 
 
 
 
 Scope: Confidentiality 
 
 
 
 The attacker may be able read the contents of unexpected files and expose sensitive data. If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism. For example, by reading a password file, the attacker could conduct brute force password guessing attacks in

- *Disproof:* Refuted when appending a new account line to the password file does not create a working login or when the file is integrity-protected and appends are rejected. Settle it by appending a test account and attempting authentication with its password; if login fails or the file is unchanged, the bypass is not possible.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/22.html); [portswigger.net](https://portswigger.net/web-security/file-path-traversal)

**Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .**

aximum length. 
 Allow usage of all characters including unicode and whitespace. There should be no password composition rules limiting the type of characters permitted. There should be no requirement for upper or lower case or numbers or special characters. 
 Ensure credential rotation when a password leak occurs, at the time of compromise identification or when authenticator technology changes. Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) . According to NIST guidelines, verifiers should not mandate arbitrary password changes (e.g., periodically). 
 Include a password strength meter to help users create a more complex password 
 zxcvbn-ts library can be used for this purpose. 
 Other language implementations of zxcvbn listed here ; however check the age and maturity of each example before use. 
 
 
 Block common and previously breach

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Avoid requiring periodic password changes; instead, encourage users to pick stro”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/)

**While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.**

t, who will do this for the user. 
 The website requires an extra step of security. 
 It is also a good thing to use when the website is for an intranet of a company or organization. 
 
 It is generally not a good idea to use this method for widely and publicly available websites that will have an average user. For example, it wouldn't be a good idea to implement this for a website like Facebook. While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined. 
 Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy. 
 For more information, see: Client-authenticated TLS handshake 
 Authentication and Error Messages ¶ 
 Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of us

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While this technique can prevent the user from having to type a password (thus p”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/)

**The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.**

password recovery), an application must respond with a generic error message regardless of whether: 
 
 The user ID or password was incorrect. 
 The account does not exist. 
 The account is locked or disabled. 
 
 The account registration feature should also be taken into consideration, and the same approach of a generic error message can be applied regarding the case in which the user exists. 
 The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application. 
 It is interesting to note that the business logic itself can bring a discrepancy factor related to the processing time taken. Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example). 
 Example using pseudo-code for a login feature:

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The objective is to prevent the creation of a discrepancy factor , allowing an a”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**The msDS-KeyCredentialLink attribute, introduced with the Windows Server 2016 Domain Functional Level to support passwordless authentication including Windows Hello for Business, accepts key credentials.**

uration, removing the Enrollee Supplies Subject flag, restricting standard user object permissions, removing the EDITF_ATTRIBUTESUBJECTALTNAME2 flag on the certificate authority, requiring certificate manager approval, removing EKUs that enable authentication, and the protection of the servers themselves, classified as Tier 0. 

 Shadow Credentials 

 This is the technique added in this revision. The msDS-KeyCredentialLink attribute, introduced with the Windows Server 2016 Domain Functional Level to support passwordless authentication including Windows Hello for Business, accepts key credentials. A malicious actor with sufficient permissions over an object adds their own key credential, authenticates by certificate and obtains a TGT as that object. 

 Two properties make it a persistence technique as much as an escalation one. The key remains valid after the target object’s password changes. Multiple key credentials can coexist on a single object, so a legitimate key and a malicious one s

- *Disproof:* Refuted when adding a key credential to msDS-KeyCredentialLink for an object does not allow authentication as that object, or when the attribute is not present on the target object. Settle it by writing a test key credential with proper permissions and attempting certificate authentication; if the logon is rejected, the shadow-credential write is blocked.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts.**

he account is locked out for (lockout duration). 
 
 Rather than implementing a fixed lockout duration (e.g., ten minutes), some applications use an exponential lockout, where the lockout duration starts as a very short period (e.g., one second), but doubles after each failed login attempt. 
 
 Amount of time to delay after each account lockout (max 2-3, after that permanent account lockout). 
 
 When designing an account lockout system, care must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts. One way this could be performed is to allow the use of the forgotten password functionality to log in, even if the account is locked out. 
 CAPTCHA ¶ 
 The use of an effective CAPTCHA can help to prevent automated login attempts against accounts. However, many CAPTCHA implementations have weaknesses that allow them to be solved using automated techniques or can be outsourced to services that can

- *Disproof:* Refuted when the lockout design does not lock out other users' accounts on repeated failures - for example when lockout is keyed to source IP, includes CAPTCHA, or allows forgotten-password login while locked. Settle it by triggering failures against one account from one source and checking whether other accounts are affected; if legitimate users' accounts are not locked, the DoS vector is absent.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [claroty.com](https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems)

**While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user.**

ge->{subject}) . "\n"; print " \n"; print "Body: " . encodeHTML($Message->{body}) . "\n"; } 
 my $q = new CGI; 
 # For purposes of this example, assume that CWE-309 and 
 
 
 
 # CWE-523 do not apply. 
 if (! AuthenticateUser($q->param('username'), $q->param('password'))) { ExitError("invalid username or password"); } 
 my $id = $q->param('id'); DisplayPrivateMessage($id); 
 
 
 
 
 
 
 
 
 
 
 
 While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user. As a result, an authenticated attacker could provide any arbitrary identifier and read private messages that were intended for other users. 
 
 
 
 
 One way to avoid this problem would be to ensure that the "to" field in the message object matches the username of the authenticated user. 
 
 
 
 
 
 
 
 
 
 

 

 
 
 
 Selected Observed
 Examples 
 
 
 Note: this is a curated list of examples for

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“While the program properly exits if authentication fails, it does not ensure tha”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/862.html); [portswigger.net](https://portswigger.net/web-security/access-control)

**Attacker registers/links attacker IdP account to victim email; victim later sign-in lands in attacker-controlled account (or vice versa takeover).**

2026 web-improve research (A2A/OpenCode cross-checked). Title: OAuth account-linking / pre-hijacking without email verification (2024-2025)

- *Disproof:* Link requires authenticated session on target account + verified-email confirmation, or email-change verification before login allowed.
- *Evidence:* high_confidence — [github.com](https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md); [workos.com](https://workos.com/blog/what-is-account-takeover)

**App token obtained via user consent accepted by M365/Google API after password change.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: Consent phishing as authentication bypass (2024-2025)

- *Disproof:* Revocation kills refresh token on password/MFA reset; enterprise consent requires admin approval, user cannot grant.
- *Evidence:* high_confidence — [abnormal.ai](https://abnormal.ai/blog/how-threat-actors-evade-phish-resistant-security); [pushsecurity.com](https://pushsecurity.com/blog/mfa-downgrade-attacks); [secportal.io](https://secportal.io/vulnerabilities/mfa-bypass)

**Victim granted backup-factor option during login despite passkey enrollment; relayed backup code yields authenticated session.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: Passkey/WebAuthn downgrade via weaker backup factor (2024-2025)

- *Disproof:* Passkey-only policy: backup factor alone never creates session, or step-up to passkey is mandatory for sensitive actions.
- *Evidence:* high_confidence — [pushsecurity.com](https://pushsecurity.com/blog/mfa-downgrade-attacks); [workos.com](https://workos.com/blog/what-is-account-takeover); [www.bleepingcomputer.com](https://www.bleepingcomputer.com/news/security/how-attackers-are-still-phishing-phishing-resistant-authentication/)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A session-puzzling candidate is confirmed only when a pre-authentication session variable, set before credentials are supplied, still determines the authenticated identity or an authorization decision after login.**

Run the discriminating test in three steps against a session you control end to end. Step 1, baseline: request an authenticated-adjacent page with no cookie at all and record the response, then log in normally and record the post-login identity, so you hold the reference answer for what your own session legitimately resolves to. Step 2, pre-login poisoning: as an anonymous visitor, take the session cookie the server issues, mutate exactly one session variable on the server side (a role, an owner id, a tenant, a user reference) using your own test values, and carry that same cookie into the login POST - do not create a second session at the login step. Step 3, authority read: after the login response, request the same authenticated-adjacent resource and compare the resolved identity and the authorization outcome against the baseline from step 1. The observation that proves the finding is a differential in authority, not in bytes: the post-login session resolves to a principal you did not authenticate as, or an action gated on role or ownership succeeds for your account where the baseline denied it. A cosmetic variable, a locale, a theme, or a cart id that is re-keyed to your authenticated user produces no differential and must be discarded.

- *Disproof:* Refuted when the post-login session resolves to the principal whose credentials were just presented, the mutated variable is overwritten rather than merged at the authentication transition, and the authorization-gated action denied in the baseline remains denied; a session value that cannot survive authentication cannot produce an authority differential.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/287.html); [portswigger.net](https://portswigger.net/web-security/authentication)

**An authentication bypass is proven by the credential-free second session carrying the victim's privileges, not by a 200 status, a redirect to a dashboard, or the absence of a login prompt on a single request.**

CWE-287 defines the weakness as the product not proving or insufficiently proving that an identity claim is correct, which makes the proof obligation about the identity assertion itself. A 302 to the post-login page proves only that the server chose to send a Location header; plenty of applications redirect before completing the session, and plenty of protected pages render a shell that fetches data client-side and fails to fetch. The field evidence that closes the finding is a fresh cookie jar with no credentials submitted that still reaches an authenticated-only resource and returns data scoped to the victim - a distinct session identifier that was never obtained through login, plus the victim-scoped payload. That pair is what a triager needs and what a status code cannot supply.

- *Disproof:* It is not a bypass if the second session carries a different identity, or if the data returned is identical for every anonymous caller (a public or cached shell), or if the privileged resource re-checks the session server-side and returns 401 or 403 on the fresh jar. Also watch for a pre-seeded anonymous session cookie that the server treats as a guest with no privileges - that is a normal unauthenticated path, not an identity claim the product failed to check.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/287.html); [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication); [portswigger.net](https://portswigger.net/web-security/authentication)

**The canonical proof is a login query in which the username predicate is a real record and the password predicate is $ne with an empty value, because a successful login then demonstrates that the server-side filter's boolean logic was attacker-shaped rather than merely loose.**

CWE-943 states the consequence that matters most: if the query expects to return exactly one administrative entity and an attacker changes which entities are returned, the application logic can pick a regular user's record and wrongly conclude the caller is an administrator. The $ne proof attacks exactly that. Because $ne matches all values that are not equal to a specified value, a filter of {username:'admin', password:{$ne:''}} authenticates as long as the admin's password field is non-empty - which it always is, since it is a hash. The evidence in a report is the returned session, the cookies, and the absence of any supplied password, together with the login-status differential between the operator payload and a wrong password. That combination, not the payload string itself, is the finding.

- *Disproof:* It is not exploitable if the application performs the credential check outside the database - a fetch-then-compare in application code, or an LDAP/AD bind - so the filter never encodes the password condition. It also fails if the account has no password field at all, in which case $ne matches every user rather than confirming anything about this one, and the returned identity must be verified before the claim is made.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/943.html); [portswigger.net](https://portswigger.net/web-security/nosql-injection)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A differential response between a known-nonexistent username and a known-existing username with a wrong password is only username enumeration if the difference is observable by an unauthenticated party, so a difference visible solely in server-side logs does not support the finding.**

The distinction that keeps this honest is between what an attacker can read and what an operator can read. The weakness requires the product to fail to prove an identity claim; a timing or message difference that the response body and status do not expose is a hardening observation, not a demonstrable enumeration channel. Hunt it as a channel test rather than a source-code judgement: submit a valid-format unknown identifier and a known-bad password, then a known-valid identifier with the same bad password, and compare status, body length, and time across many samples to separate a real signal from noise. Single-shot timing comparisons on a noisy network produce findings that do not survive a re-test, which is why the class is under-reported as often as over-reported.

- *Disproof:* It is a real enumeration channel if the two responses differ observably to the unauthenticated requester - a different status, a distinguishable body, a materially different response time after averaging, or a redirect difference. Note also that some differentials are legitimate: RFC 7235 describes 401 responses that carry a possibly new challenge, and browsers handling cross-origin images no longer trigger authentication dialogs, so a differential that depends on browser behaviour is not a server-side enumeration primitive.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc7235.html)

**A 403 returned after credentials are accepted is the specified response for valid-but-insufficient credentials and must not be filed as broken authentication, because authentication succeeded and authorization refused.**

The two failure modes are deliberately distinguished in HTTP. MDN states that a server receiving valid credentials that are inadequate to access a given resource should respond 403 Forbidden, and that unlike 401 or 407 the browser will not propose another attempt because authentication is impossible for that user. RFC 7235 draws the same line at the challenge level: a 401 carries a WWW-Authenticate challenge, so the client is invited to retry. CWE-287 also warns against conflating the two, noting that use of 'Auth' as an abbreviation is discouraged precisely because it blurs authentication and authorization. In the field this means a login form returning 403 for a low-privilege account is the control working - reporting it as an authn flaw invites a fix that breaks the authorization model.

- *Disproof:* It IS an authentication defect if the 403 is returned in place of a 401 when the credentials themselves are wrong or absent, because the client is then never invited to supply them and legitimate users are locked out - or if the application reveals the 403 only after it has already established a session, meaning the session was granted and then the response shape confused the test. Distinguish by whether any correct credential for that user can obtain access, not by the status code alone.
- *Evidence:* high_confidence — [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/Authentication); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc7235.html)

**An OAuth device authorization grant that the resource owner completes in person at the verification endpoint the provider printed is the intended flow and is not an authentication bypass, because the grant is authorized by the account holder rather than captured from them.**

The lookalike: you run a device-code flow, the code and user_code are shown to you, you enter them on the identity provider's verification URI, approve, and the token endpoint then returns tokens. Scanners and careless manual testing both record this as an authentication bypass because tokens were minted. The discriminator is who authorized the grant. In the intended flow the human who typed the user_code IS the account holder, acting deliberately at the endpoint the provider printed; the attacker never holds the account and gains nothing they did not already have. The bypass case is different in kind: the same grant is accepted by an endpoint that was never intended to serve it, so the resource owner's approval is laundered through a component that should not have honoured it. Test the discriminator by reading the verification_uri the provider issued and confirming it is the provider's own host, and by confirming the human who approved is the account holder. Report the second case; discard the first.

- *Disproof:* Refuted when the verification endpoint the grant was completed at is the identity provider's own published URI, and the account that approved is the account whose token was issued; where the approving human is the resource owner acting deliberately, no identity was claimed that the claimant could not already prove.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/287.html); [portswigger.net](https://portswigger.net/web-security/oauth)

**A session variable populated before login that carries no privilege and is discarded at authentication is session-puzzling surface, not an authentication bypass, and is only a bypass once the pre-login value determines an authenticated identity.**

The lookalike: you browse as an anonymous visitor, the server issues a session cookie, you edit one session variable (a role, a user id, a cart owner, an isAdmin flag), you then log in, and the response shows an elevated identity or an object that should not be yours. The discriminating test is whether the pre-login value survived the authentication transition with authority, not whether it existed. Two observations settle it. First, whether the variable is present in the session at all before credentials are supplied - if it is only written after authentication, the pre-login edit cannot have influenced anything. Second, whether the post-login identity is the one you authenticated as: the winning case is your own account returning data or actions belonging to a different principal. What refutes the finding is the case where the pre-login variable is cosmetic (a theme, a locale, a cart id that is re-keyed to the authenticated user) and the post-login session resolves solely from the credential that was just presented. Distinguish this from a genuine session-puzzling bug, where improper handling of session variables does lead to authentication bypasses or account takeover: the class of defect is the same, the evidence threshold is not.

- *Disproof:* Refuted when the session variable observed before authentication is never read on any post-login code path, or when the post-login session resolves exclusively from the credential just presented and the edited pre-login value is overwritten rather than merged; a token that carries no principal and confers no authority cannot be an authentication bypass.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/287.html)

## 6. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**An OAuth device authorization grant completed by a user is a legitimate authorization flow unless the resulting token is accepted by an endpoint that was never meant to honour that provisioner, which is the actual bypass condition.**

The bypass is an endpoint-scope mismatch, not the social engineering. In the device authorization grant flow, an attacker socially engineers someone into logging into an application with legitimate credentials; the service generates a token that is then obtained by the threat actor, giving the attacker control of the account, and the lures typically claim that the device code is a one-time password. Everything up to token issuance is the flow working as designed, and the same flow is available to sanctioned red teams. The failure that constitutes a bypass is downstream, where the authorization is honoured somewhere it does not belong. A documented certificate-authority case is exactly that shape: tokens that specify an ACME provisioner are accepted by non-ACME endpoints, because the ACME-specific endpoints throw an error indicating that token auth is not supported while other endpoints in the service perform token authorization depending on the provisioner used, and it does not seem that those endpoints were intended to work with ACME. The /sign endpoint there uses the provisioners AuthorizeSign method to validate the provided token. So the detection rule is: a device code flow is a phishing signal, an account-takeover signal, or a sanctioned test; it becomes a bypass finding only when a token minted under one authorization context is accepted by an endpoint that declares a different one. Name both the issuing provisioner and the accepting endpoint.

- *Disproof:* Every token issued by the device authorization flow is rejected by endpoints configured for a different provisioner, and acceptance is limited to the endpoints that declare that provisioner, showing no endpoint-scope mismatch exists.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/287.html); [proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover); [talosintelligence.com](https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2242)

**Where several parties are hosted under one canonical root URI and separated only by an HTTP Basic realm, a credential accepted for one path is reusable at every other path on that origin, so the protection boundary is the origin rather than the resource.**

RFC 7235 states this as a security consideration rather than folklore: schemes relying solely on the realm mechanism expose credentials to all resources on an origin server, and clients that have authenticated to one resource can reuse the same credentials elsewhere on that origin, making it possible for a different resource to harvest credentials for the others. The suggested mitigations are separating protection spaces by host name or port, or restricting direct access to the Authorization header. In hunting terms, this converts an assumed per-path authentication boundary into an origin-wide one, and it changes what a finding means: an injection or XSS on a low-value path becomes a credential-theft path against a high-value sibling. nginx's auth_basic model shows the same shape, since access can be limited by address, by subrequest result, or by JWT rather than by password alone.

- *Disproof:* It does not apply where the schemes in use bind the credential to a narrower scope - cookie sessions scoped to a path, a scheme with per-resource tokens, or separate host names or ports per party, which is exactly the mitigation the RFC names. Verify the deployment's actual realm values and host layout before reporting; a site that already separates parties by hostname is not exposed to this, and cookie-based applications do not send a reusable Authorization header at all.
- *Evidence:* high_confidence — [nginx.org](https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc7235.html)

**An unauthenticated bind carrying a name but no password resolves to an anonymous authorization association, so it is an authentication bypass exactly when the application treats an anonymous-but-successful bind as an authenticated user.**

Mechanism: An unauthenticated bind carrying a name but no password resolves to an anonymous authorization association, so it is an authentication bypass exactly when the application treats an anonymous-but-successful bind as an authenticated user. How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is NOT a bypass when the application checks the bind DN it obtained back and rejects the empty or anonymous case, or when the directory is configured to require authentication; it IS a bypass when the application only inspects the bind result code and proceeds, because the connection is then authorised as anonymous.

- *Disproof:* It is NOT a bypass when the application checks the bind DN it obtained back and rejects the empty or anonymous case, or when the directory is configured to require authentication; it IS a bypass when the application only inspects the bind result code and proceeds, because the connection is then authorised as anonymous.
- *Evidence:* high_confidence — [openldap.org](https://www.openldap.org/doc/admin24/security.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4511.txt)

## 7. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**An OAuth login flow that omits the state parameter does not yield account takeover on its own but binds the victim to the attacker's identity through login CSRF, and it is the account binding rather than the token theft that carries the chain.**

Keep the two outcomes separate, because conflating them is the standard over-claim. Without state, the client cannot prove the callback belongs to the login it initiated. That produces login CSRF: the victim's browser is walked through a flow that ends with the victim's session bound to the attacker's upstream identity. PortSwigger is explicit that where a site allows users to log in exclusively via OAuth the state parameter is arguably less critical, but that not using it can still allow login CSRF attacks whereby the user is tricked into logging in to the attacker's account. The account-takeover branch is a different defect on a different field: redirect_uri validation, where a whitelist of genuine callback URIs registered with the OAuth service is the control, and a code delivered to an attacker endpoint can then be exchanged. Chain the two only when both are proven: login CSRF binds the victim into the attacker's account, and a lax redirect_uri is what lets the attacker control which upstream identity was bound in the first place. Report the binding with two identities observed, not with a decoded token.

- *Disproof:* Refuted when the client compares the returned state against the value it stored at initiation and rejects a mismatch, or when the site offers a non-OAuth login path the attacker cannot reach; without an unbound callback or a lax redirect_uri there is no login CSRF primitive to chain.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations); [portswigger.net](https://portswigger.net/web-security/oauth)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
