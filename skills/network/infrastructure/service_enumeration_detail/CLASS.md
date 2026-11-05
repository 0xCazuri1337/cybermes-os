<!-- GENERATED from db/wks.db — do not edit -->
# Service-Specific Configuration Assessment

## Definition

A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.

- **CWE:** CWE-16
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["service configuration", "configuration assessment", "service hardening", "protocol configuration", "misconfigured service"]

Canonical home for `service_enumeration_detail`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**No exposed-service claim is valid until the documented service inventory is recorded, because a port answering with its documented banner is inventory, not exposure.**

Mechanism: the prerequisite lists documented services per host and port, then replays the enumeration probe and compares each answer against the inventory. Only undocumented answers advance to an exposure claim. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every answering port is in the documented inventory with its expected response; then the enumeration found no undocumented service.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**An anonymous access signal in the service configuration is verified by comparing an anonymous session response against an authenticated baseline that requires credentials.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the service configuration with an anonymous session and compare against an authenticated baseline; verify the signal only when anonymous access returns data. Replay the probe to confirm the differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates anonymous access as a signal from a service that requires authentication.

**Sequential destination IP probing within a time window is the signal of network service discovery, because ordinary traffic does not sweep addresses in order.**

Mechanism: a scanner walks destination addresses and ports in sequence, producing correlated socket connections across many hosts. Detection correlates process creation, socket connections and sequential probing. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the sequential connections originate from a documented monitoring or inventory host; then the pattern is administration, not discovery.

**A convincing observation for this class is: The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding.**

Derived from service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure) states the full boundary.

**A convincing observation for this class is: Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.**

Derived from service_enumeration_detail.fp_rule.auto.derived, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration_detail.fp_rule.auto.derived) states the full boundary.

## Exploitation

**Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit.**

OP. Typical use cases for CORS include loading resources from content delivery networks (CDNs), requesting APIs across multiple domains, and facilitating third-party integration. However, improperly implementing CORS in your application poses security risks. You may open your app to a cross-site request forgery (CSRF) attack, which tricks users into performing unwanted actions on the application. Plus, overly permissive configurations can allow unauthorized access to user data and sensitive information between origins, potentially causing data breaches or exposing vulnerabilities for bad actors to exploit. For instance, you may be tempted to use the allow all wildcard, denoted by an asterisk ( * ), for the Access-Control-Allow-Origin HTTP header value. This CORS configuration permits any origin to interact with your application, opening the door to potential vulnerability. So, instead, opt for specific, restrictive configurations. For dynamic settings of allowed origins, consider leveraging environ

*Disproof:* Refuted when the response does not reflect the requesting Origin in Access-Control-Allow-Origin or does not allow credentials for an untrusted origin. Settle it by sending a request with a malicious Origin header and inspecting the CORS response headers; if the origin is not reflected, the permissive exposure is absent.

**As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.**

to potential cyber attacks due to vulnerabilities or weaknesses within an organization's CPS environment. Due to a growing attack surface, critical infrastructure organizations have been left with various points of exposure that an adversary can exploit. These entry points may lead to an attacker gaining unauthorized access, disrupting essential services, or causing various other forms of harm.  As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited. The ultimate goal of exposure management is to reduce an organization's exposure or attack surface by locating vulnerabilities within their critical environment in order to minimize risk. Why is Exposure Management Important?  Exposure management is essential for critical infrastructure organizations to implement because the cybersecurity landscape is incredibly dynamic — with new vulnerabilities

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".

**Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page.**

require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint). 
 For example, an application may require MFA for the first login from a particular device but not for subsequent logins from that device. Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page. 
 Another option is the opposite approach where an application allows low risk access with just something that identifies the device (e.g., a specific mobile device fingerprint, a persistent cookie and browser fingerprint, etc. from the previous IP address) and then gradually requires stronger authentication for more sensitive operations. An example might be to allow someone to trigger something

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Alternatively, a single sign-on solution may authenticate the user and allow them to remai".

**Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example).**

nsideration, and the same approach of a generic error message can be applied regarding the case in which the user exists. 
 The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application. 
 It is interesting to note that the business logic itself can bring a discrepancy factor related to the processing time taken. Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example). 
 Example using pseudo-code for a login feature: 
 
 First implementation using the "quick exit" approach 
 
 IF USER_EXISTS(username) THEN
 password_hash=HASH(password)
 IS_VALID=LOOKUP_CREDENTIALS_IN_STORE(username, password_hash)
 IF NOT IS_VALID THEN
 RETURN Error("Invalid Username or Password!")
 ENDIF
ELSE
 RETURN Error("Invalid Username or Password!")
ENDIF
 
 It can be clearly seen that i

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Indeed, depending on the implementation, the processing time can be significantly differen".

**Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) .**

aximum length. 
 Allow usage of all characters including unicode and whitespace. There should be no password composition rules limiting the type of characters permitted. There should be no requirement for upper or lower case or numbers or special characters. 
 Ensure credential rotation when a password leak occurs, at the time of compromise identification or when authenticator technology changes. Avoid requiring periodic password changes; instead, encourage users to pick strong passwords and enable Multifactor Authentication Cheat Sheet (MFA) . According to NIST guidelines, verifiers should not mandate arbitrary password changes (e.g., periodically). 
 Include a password strength meter to help users create a more complex password 
 zxcvbn-ts library can be used for this purpose. 
 Other language implementations of zxcvbn listed here ; however check the age and maturity of each example before use. 
 
 
 Block common and previously breach

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Avoid requiring periodic password changes; instead, encourage users to pick strong passwor".

**Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session.**

ds Only Over TLS or Other Strong Transport ¶ 
 See: Transport Layer Security Cheat Sheet 
 The login page and all subsequent authenticated pages must be exclusively accessed over TLS or other strong transport. Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location. Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session. 
 Require Re-authentication for Sensitive Features ¶ 
 In order to mitigate CSRF and session hijacking, it's important to require the current credentials for an account before updating sensitive account information such as the user's password or email address -- or before sensitive transactions, such as shipping a purchase to a new address. Without this countermeasure, an attacker may be able to

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Failure to utilize TLS or other strong transport for authenticated pages after login enabl".

**Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location.**

and forgets to log out. Another person could then use that active session. If we don't verify the current password, this other person may be able to change the password. 
 
 Transmit Passwords Only Over TLS or Other Strong Transport ¶ 
 See: Transport Layer Security Cheat Sheet 
 The login page and all subsequent authenticated pages must be exclusively accessed over TLS or other strong transport. Failure to utilize TLS or other strong transport for the login page allows an attacker to modify the login form action, causing the user's credentials to be posted to an arbitrary location. Failure to utilize TLS or other strong transport for authenticated pages after login enables an attacker to view the unencrypted session ID and compromise the user's authenticated session. 
 Require Re-authentication for Sensitive Features ¶ 
 In order to mitigate CSRF and session hijacking, it's important to require the current credentials for an account before updating sensitive account informa

*Disproof:* Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Failure to utilize TLS or other strong transport for the login page allows an at”) does not occur under a test that isolates that control.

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

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Incorrectly implemented error messages in the case of authentication functionality can be ".

**As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.**

to potential cyber attacks due to vulnerabilities or weaknesses within an organization's CPS environment. Due to a growing attack surface, critical infrastructure organizations have been left with various points of exposure that an adversary can exploit. These entry points may lead to an attacker gaining unauthorized access, disrupting essential services, or causing various other forms of harm.  As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited. The ultimate goal of exposure management is to reduce an organization's exposure or attack surface by locating vulnerabilities within their critical environment in order to minimize risk. Why is Exposure Management Important?  Exposure management is essential for critical infrastructure organizations to implement because the cybersecurity landscape is incredibly dynamic — with new vulnerabilities

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".

**While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication.**

s an often preferred method for single sign-on implementations whenever enterprise federation is required for web services and web applications. 
 See also: SAML Security Cheat Sheet 
 FIDO ¶ 
 The Fast Identity Online (FIDO) Alliance has created two protocols to facilitate online authentication: the Universal Authentication Framework (UAF) protocol and the Universal Second Factor (U2F) protocol. While UAF focuses on passwordless authentication, U2F allows the addition of a second factor to existing password-based authentication. Both protocols are based on a public key cryptography challenge-response model. 
 UAF takes advantage of existing security technologies present on devices for authentication including fingerprint sensors, cameras (face biometrics), microphones (voice biometrics), Trusted Execution Environments (TEEs), Secure Elements (SEs), and others. The protocol is designed to plug these device capabilities in

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While UAF focuses on passwordless authentication, U2F allows the addition of a second fact".

**A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint).**

nly email . This method carries risks and requires user vigilance. 
 
 
 Regular social engineering training is crucial. System administrators and help desk staff should be trained to follow the prescribed process and recognize and respond to social engineering attacks. Refer to CISA's "Avoiding Social Engineering and Phishing Attacks" for guidance. 
 
 
 Adaptive or Risk Based Authentication ¶ 
 A feature of more advanced applications is the ability to require different authentication stages depending on various environmental and contextual attributes (including but not limited to, the sensitivity of the data for which access is being requested, time of day, user location, IP address, or device fingerprint). 
 For example, an application may require MFA for the first login from a particular device but not for subsequent logins from that device. Alternatively, a single sign-on solution may authenticate the user and allow them to remain logged in for a day but require a reauthentication if they try to access their profile page. 
 Another option is the opposite approach where an application allows low r

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A feature of more advanced applications is the ability to require different authentication".

**Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords .**

trative rather than as absolute measures of password strength. 
 Attackers commonly use password guessing techniques that leverage common-password dictionaries and password lists, and may use previously compromised credentials in credential stuffing attacks. These behaviors are reflected in MITRE ATT&CK T1110 – Brute Force , including Password Guessing, Password Spraying, and Credential Stuffing. Screening passwords against blocklists helps prevent users from selecting passwords that are commonly used or already known to attackers, as recommended by NIST SP 800-63B – Passwords . 
 
 
 Do not silently truncate passwords. The Password Storage Cheat Sheet provides further guidance on how to handle passwords that are longer than the maximum length. 
 Allow usage of all characters including unicode and whitespace. There should be no password composition rules limiting the type of characters permitted. There should be no requirement for upper or lower case or numbers or specia

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Screening passwords against blocklists helps prevent users from selecting passwords that a".

**While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined.**

t, who will do this for the user. 
 The website requires an extra step of security. 
 It is also a good thing to use when the website is for an intranet of a company or organization. 
 
 It is generally not a good idea to use this method for widely and publicly available websites that will have an average user. For example, it wouldn't be a good idea to implement this for a website like Facebook. While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined. 
 Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy. 
 For more information, see: Client-authenticated TLS handshake 
 Authentication and Error Messages ¶ 
 Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of us

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While this technique can prevent the user from having to type a password (thus protecting ".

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

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The application may return a different HTTP Error code depending on the authentication att".

**The counter of failed logins should be associated with the account itself, rather than the source IP address, in order to prevent an attacker from making login attempts from a large number of different IP addresses.**

urity mechanism used to prevent an attacker from making too many attempts at guessing a password through normal interactive means, it includes the following controls: 
 
 Maximum number of attempts. 
 
 Account Lockout ¶ 
 The most common protection against these attacks is to implement account lockout, which prevents any more login attempts for a period after a certain number of failed logins. 
 The counter of failed logins should be associated with the account itself, rather than the source IP address, in order to prevent an attacker from making login attempts from a large number of different IP addresses. There are a number of different factors that should be considered when implementing an account lockout policy in order to find a balance between security and usability: 
 
 The number of failed attempts before the account is locked out (lockout threshold). 
 The time period that these attempts must occur within (observation window). 
 How long the account is locked out for (lockout duration).

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The counter of failed logins should be associated with the account itself, rather than the".

**The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application.**

password recovery), an application must respond with a generic error message regardless of whether: 
 
 The user ID or password was incorrect. 
 The account does not exist. 
 The account is locked or disabled. 
 
 The account registration feature should also be taken into consideration, and the same approach of a generic error message can be applied regarding the case in which the user exists. 
 The objective is to prevent the creation of a discrepancy factor , allowing an attacker to mount a user enumeration action against the application. 
 It is interesting to note that the business logic itself can bring a discrepancy factor related to the processing time taken. Indeed, depending on the implementation, the processing time can be significantly different according to the case (success vs failure) allowing an attacker to mount a time-based attack (delta of some seconds for example). 
 Example using pseudo-code for a login feature:

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The objective is to prevent the creation of a discrepancy factor , allowing an attacker to".

**This section outlines when and how to trigger re-authentication to protect users and prevent unauthorized access.**

ut needing to know the user's current credentials. Additionally, an attacker may get temporary physical access to a user's browser or steal their session ID to take over the user's session. 
 Re-authentication After Risk Events ¶ 
 Overview: 
Re-authentication is critical when an account has experienced high-risk activity such as account recovery, password resets, or suspicious behavior patterns. This section outlines when and how to trigger re-authentication to protect users and prevent unauthorized access. For further details, see the Require Re-authentication for Sensitive Features section. 
 When to Trigger Re-authentication ¶ 
 
 Suspicious Account Activity 
 When unusual login patterns, IP address changes, or device enrollments occur 
 Account Recovery 
 After users reset their passwords or change sensitive account details 
 Critical Actions 
 For high-risk actions like changing payment details

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This section outlines when and how to trigger re-authentication to protect users and preve".

**Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy.**

and publicly available websites that will have an average user. For example, it wouldn't be a good idea to implement this for a website like Facebook. While this technique can prevent the user from having to type a password (thus protecting against an average keylogger from stealing it), it is still considered a good idea to consider using both a password and TLS client authentication combined. 
 Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption, this will break certificate authentication unless the site is allowed on the proxy. 
 For more information, see: Client-authenticated TLS handshake 
 Authentication and Error Messages ¶ 
 Incorrectly implemented error messages in the case of authentication functionality can be used for the purposes of user ID and password enumeration. An application should respond (both HTTP and HTML) in a generic manner. 
 Authentication Responses ¶ 
 Using any of the authentication mechanisms

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Additionally, if the client is behind an enterprise proxy that performs SSL/TLS decryption".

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

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Regarding the user enumeration itself, protection against brute-force attacks is also effe".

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

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In return, the response time will be different for the same error, allowing the attacker t".

**A default service configuration technique verifies permissive configuration by comparing the default install response against a hardened policy baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the default configuration and compare against a hardened policy baseline; verify only when the default install returns the permissive configuration. Record the request response and replay.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a default configuration from a hardened service policy.

**Port, vulnerability and wordlist scans discover network services, because each scan records which ports answer and what the service returns.**

Mechanism: a scan sends traffic to each port and records open ports plus banner and probe responses. The hunter compares scan results against a baseline of documented services to identify undocumented listeners. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every open port corresponds to a documented service with its expected banner; then the scan discovered nothing beyond the known inventory.

**The IANA service name and port registry identifies which protocol a port carries, because registration ties each service name to its transport protocol and port number.**

Mechanism: the registry records the service name alongside TCP or UDP port assignment, so an enumerator maps an open port to its registered service before probing. The hunter compares the observed banner against the registered service for that port. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the banner contradicts the registered service for the port; then the service is not the registered protocol and further probing must identify it independently.

**A service banner version technique verifies version disclosure by comparing the banner version response against a baseline service that suppresses its version.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the banner and compare the version against a baseline that suppresses version; verify only when the exact build is disclosed. Replay the probe and compare the baseline.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a generic banner from a version disclosure that enables targeted exploitation.

**Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration assessment before any weakness is asserted.**

This is the step that separates an enumeration report from a finding. The same open port with the same banner is a different risk depending on whether the protocol requires signing, whether the authentication method is replayable, and whether failed attempts are locked out — and the configuration values that decide it are precisely the ones an attacker must get right for their technique to work. The two exemplar controls are authentication policy (multi-factor defeats replayable credential attacks; account lockout is the common protection against brute force but must be balanced so it cannot itself be used to deny service by locking other users out) and the protocol configuration of the service itself. So the assessment procedure is: identify the service, read its authentication and signing configuration, then evaluate the specific weakness against that configuration. A weakness reported without the configuration step is a hypothesis, and its disproof lives in the configuration.

*Disproof:* If the service enforces signing and strong authentication with lockout applied, then the protocol weaknesses that enumeration would suggest are not reachable and the class yields no finding for that service.

## Variations

**A Leafminer variant of service enumeration scans network services to search for vulnerabilities in the victim system, because the enumeration pairs each discovered service with a vulnerability check.**

Test procedure: record the services and known vulnerabilities for a baseline host, then scan the target services and compare the vulnerability hits against the baseline and against a host with no services as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Vulnerability hits returned for scanned services that match the baseline list show the variant searched services for vulnerabilities.

*Disproof:* Refuted when scanning the services returns no vulnerability hits while the baseline host returns hits, so the variant did not search services. The distinguishing check is the vulnerability hits for the target versus the baseline host.

**A NetScan variant of service enumeration enumerates network services in victim environments, because the scanner probes ports and records which service answers on each open port.**

Test procedure: record the service list for a known host as the baseline, then run the network service scan against the same host and compare the enumerated services against the baseline and against a closed-port host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Services enumerated on the target that match the baseline host list show the scanner enumerated network services.

*Disproof:* Refuted when the scan returns no services or only the closed-port control result while the baseline host responds, so enumeration did not occur. The distinguishing check is the scanned service list versus the baseline host.

**An RDP and SMB variant of service enumeration scans the network for open ports and vulnerable instances of RDP and SMB protocols, because the scan flags both the open port and the protocol version on that port.**

Test procedure: record the RDP and SMB responses for a known vulnerable host as the baseline, then scan the target subnet and compare the flagged RDP and SMB instances against the baseline and against a patched host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Open RDP or SMB ports flagged with vulnerable protocol details that match the baseline show the variant enumerated them.

*Disproof:* Refuted when the scan flags no RDP or SMB instances and matches the patched control while the baseline host is flagged, so the variant did not enumerate vulnerable services. The distinguishing check is the flagged instances versus the patched control.

**The cloud variant of service discovery searches for services on other cloud hosts, because cloud addressing lets a scanner enumerate neighbors without the victim's network.**

Mechanism: in cloud environments the same port and wordlist scans target other hosts in the tenancy. The hunter compares cloud-host scan results against the documented service inventory for that tenancy. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every discovered cloud service is documented for the tenancy; then no undocumented service was found in the cloud variant.

**Permissive service configuration is a variant where a service is configured with a permissive policy that allows unauthenticated or unencrypted access.**

Mechanism: a permissive service configuration allows access without authentication or encryption, so service enumeration shows the permissive policy in effect. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the service requires authentication and encryption and a plaintext unauthenticated request is rejected.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.service_enumeration_detail.auto.01` — service_enumeration_detail: observe, exercise, confirm (goal: `Establish, exercise and confirm a service_enumeration_detail condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a service_enumeration_detail finding until it is distinguished from the adjacent behaviour this class also covers. "Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration..." and "As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Whether a service's protocol weaknesses are reachable is decided by that service's own configuration — signing requirements, binding, authentication method and lockout policy — so service identification must be followed by configuration...

Adjacent behaviour that produces the same observable result: As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "As a result, it is imperative that organizations implement exposure ma" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**A TCP banner that reveals the service name and version is information disclosure and is not an authorization bypass, an authentication weakness, or a remote-code-execution finding; file it under information disclosure only, and only when the version actually maps to a known-vulnerable build.**

The observable that triggers this false positive is a TCP banner that reveals the service name and version, escalated from information disclosure into an access-control or authentication finding. The banner is read without authenticating, so nothing was bypassed and no trust boundary was crossed; CAPEC rates port-scanning-derived information of this kind as low severity, and exposure management treats an open port as risk only once a vulnerability is located on it. Two conditions lift the banner out of this rule: the disclosed version maps to a published CVE with a demonstrated exploit path, or the banner itself discloses a credential or an internal hostname that was not already inside the assessment scope. Absent those, the banner is reconnaissance output and belongs in neither an authorization nor an authentication finding.

*Disproof:* The disclosed version maps to a published CVE with a working exploit path, or the banner itself carries a credential or internal hostname that was not already known to the assessment scope - in which case the disclosure is materially different from a routine version string.

**An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.**

Mechanism: the rejection rule sends a benign request and compares the response against the vendor's documented normal response. A normal response confirms the rule; anomalous behaviour defeats it. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
**Hypothesis:** A banner naming a service version proves the service is a known CVE match
- Invalidated by: the banner version was outside the advisory range and the benign probe behaved normally, so no CVE matched
- **Rejection rule:** a banner version is not a CVE match; require the version to fall inside the advisory range and affected behaviour to be observed

**Hypothesis:** An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.
- Invalidated by: Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the service shows exploitability and the rule does not apply.
- **Rejection rule:** An open port does not prove the service behind it is exploitable, because exploitability requires anomalous behaviour or a matched advisory beyond the open port.

**Hypothesis:** A service that allows anonymous access proves it is misconfigured
- Invalidated by: the anonymous session could read only the public help text and no configuration or data, so anonymous access exposed nothing sensitive
- **Rejection rule:** anonymous access is not misconfiguration until it exposes data or control beyond the public surface; compare anonymous and authenticated views

**Hypothesis:** A default banner proves default credentials will work
- Invalidated by: the default credential was rejected and the service required a changed credential, so the banner did not imply working defaults
- **Rejection rule:** a default banner is not a working default credential; require the default credential to actually authenticate before reporting

## Validation

**A service validation compares the probe response against the vendor's documented normal response, because a normal response proves the service behaves as designed.**

Mechanism: the validator sends a benign probe, records the response status and body, and compares both against the documented normal response and against a baseline from a known-good host. A differential validates anomalous behaviour. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the probe response matches the documented normal response on both hosts; then no anomalous behaviour is validated.

**NMAP used for remote system discovery and enumeration proves service enumeration when the scan lists services on target hosts.**

Test procedure: record the known services as the baseline, then run NMAP and compare the listed services against the baseline and against a no-scan control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Services that appear only after NMAP prove enumeration.

*Disproof:* Refuted when an NMAP scan lists no services beyond the baseline and the result matches the no-scan control, so enumeration did not occur. The distinguishing check is the scanned services versus the baseline.

**A host that does not answer ICMP can still be proven up by finding open ports, because a TCP connection attempt that receives a SYN/ACK proves the host and port are reachable.**

Test procedure: record the ICMP response for a responsive host as the baseline, then probe TCP ports on a non-responsive host and compare the connection results against the baseline and against a filtered host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Open ports found on a host that does not answer ICMP prove the host is up via port discovery.

*Disproof:* Refuted when TCP probes to the non-responsive host produce no SYN/ACK and match the filtered control, so no open port proved the host up. The distinguishing check is the TCP probe result versus the filtered control.

**A service enumeration test compares the banner version against the vendor advisory, because a banner naming an unaffected version proves no vulnerability.**

Mechanism: the test requests the service banner, records the named version, then compares it against the advisory's affected version list. Only a match plus observed affected behaviour proves exposure. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the banner version is not listed in the advisory or the affected behaviour is absent; then the banner alone proves no vulnerability and the test fails.

**A service configuration test verifies detailed service enumeration by comparing the service banner version and patch level against a baseline service with a hardened configuration and no version disclosure.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the service banner and compare the version and build against a baseline hardened service configuration that returns no version; verify detailed enumeration only when the banner discloses the version and a replay confirms the same response. Record the request response differential and compare the policy baseline.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening service from a detailed configuration disclosure that identifies the exact version.

**Service version detail is proved by a version request that returns the exact build and patch level of the service.**

Mechanism: a service version detail request returns build and patch level information, enumerating the exact service version. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the version request returns only a generic product name with no build or patch level detail.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1046/>
  - <https://attack.mitre.org/techniques/T1133/>
- **capec.mitre.org** (standard)
  - <https://capec.mitre.org/data/definitions/300.html>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **claroty.com** (writeup)
  - <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/16.html>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
- **nmap.org** (docs)
  - <https://nmap.org/docs.html>
- **portswigger.net** (docs)
  - <https://portswigger.net/web-security/cors/>
- **raw.githubusercontent.com** (standard)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc6335.html>
- **snyk.io** (writeup)
  - <https://snyk.io/blog/security-implications-cors-node-js/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
