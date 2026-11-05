<!-- GENERATED from db/wks.db — do not edit -->
# Password Attacks against Active Directory

## Definition

Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.

- **CWE:** CWE-521
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["password spraying", "spray", "password attack", "password quality", "credential stuffing", "password reuse", "lockout evasion"]

Canonical home for `password_attacks`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

Not yet researched.

## Exploitation

**Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.**

This can be used to create an oracle that can tell whether a token begins with a certain sequence of characters or not. When the query matches a user, the server’s password policy is returned, but when it does not return any result the method returns an error. An attacker can repeatedly make guesses and observe the oracle’s response to see if our guess was correct, until the whole token is known. Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password. This enables access to more attack surface because authenticated users, while having no special privileges, can use a lot more of Rocket.Chat’s features. NoSQL Injection #2: Elevating Privileges Taking over a user account with the previously described NoSQL injection was noisy: the user got a password reset email, was logged out, and cannot log in because the password was changed. If that happens

*Disproof:* Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.

**The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords.**

crosoft Entra Connect compromise 

 Microsoft Entra Connect synchronises Active Directory with Microsoft Entra ID. The default configuration, password hash synchronisation, PHS (30), creates two objects: a user object in Active Directory prefixed MSOL, and an object in Entra ID prefixed Sync. The MSOL object holds replication permissions, which is to say exactly the permissions a DCSync requires. The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords. 

 Administrative access to a Microsoft Entra Connect server allows the cleartext passwords of both objects to be extracted, notably with AADInternals. The first yields the hashes of the whole directory, the second allows the password of an object holding the Global Administrator role to be set, and therefore full control of the cloud estate. The other common configuration, pass-through authentic

*Disproof:* Refuted when the Sync object lacks the Directory Synchronisation Accounts permissions and cannot create, modify, delete user objects or set passwords. Settle it by using the Sync account to attempt each operation against a test object; if the operations are denied, the role does not grant those rights.

**The variant applies to user objects configured not to require Kerberos pre-authentication.**

PN; create them as group Managed Service Accounts, gMSA (11), which enforce a 120-character password on automatic rotation, or failing that a password of at least 30 characters, unique and managed; grant them the minimum privileges needed and keep them out of highly privileged groups; enable AES (12) encryption, since Active Directory uses RC4 by default for service tickets. 

 AS-REP Roasting 

 The variant applies to user objects configured not to require Kerberos pre-authentication. The ticket granting ticket, TGT (13), is then returned in the authentication server response, encrypted with the password hash, and cracks in the same way. That configuration exists only to support systems older than Kerberos version 5. 

 Detection rests on event 4768, generated on a TGT request, with the same volume logic over a short window. Event 4625 adds to it: AS-REP Roasting can be execut

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The variant applies to user objects configured not to require Kerberos pre-authe”) does not occur under a test that isolates that control.

**Event 4625 adds to it: AS-REP Roasting can be executed before any authentication, without a valid user object, which produces a logon failure while the ticket is still issued.**

nfigured not to require Kerberos pre-authentication. The ticket granting ticket, TGT (13), is then returned in the authentication server response, encrypted with the password hash, and cracks in the same way. That configuration exists only to support systems older than Kerberos version 5. 

 Detection rests on event 4768, generated on a TGT request, with the same volume logic over a short window. Event 4625 adds to it: AS-REP Roasting can be executed before any authentication, without a valid user object, which produces a logon failure while the ticket is still issued. Correlating 4625 with 4768 establishes whether the technique was executed in the context of a valid user object. Events 4738 and 5136 record changes to the pre-authentication setting. 

 
 Point of caution 
 Table 2 of the guidance places the encryption type observation in the row for event 4768, but its text refers twice to event 4769. Since the TGT request is event 4768, that is the identifier

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Event 4625 adds to it: AS-REP Roasting can be executed before any authentication, without ".

**There is a single mitigating control: require Kerberos pre-authentication on all user objects.**

entication setting. 

 
 Point of caution 
 Table 2 of the guidance places the encryption type observation in the row for event 4768, but its text refers twice to event 4769. Since the TGT request is event 4768, that is the identifier on which the Ticket Encryption Type field must be filtered for AS-REP Roasting. A rule written by copying the text of the guidance would watch the wrong event. 
 

 There is a single mitigating control: require Kerberos pre-authentication on all user objects. For the rare cases where it must be waived, the guidance calls for minimum privileges, exclusion from highly privileged groups, and a password of at least 30 characters for service accounts and at least 15 characters for users. 

 Password spraying 

 Password spraying tries a single password, or a small set of passwords, against a wide list of user objects, staying below the lockout threshold. T

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“There is a single mitigating control: require Kerberos pre-authentication on all”) does not occur under a test that isolates that control.

**Second point: MFA is largely ineffective against this technique once initial access has been obtained, because authentication can be made directly to a Domain Controller over NTLM (14), which does not support it.**

Administrator account is not subject to the account lockout threshold. Even when it reports as locked out, it can still be authenticated to if the correct password is supplied, which clears the locked status and resets the bad password count. It should therefore be treated as a break glass account, with a password of at least 30 characters, marked as sensitive and not delegable, and monitored. 

 Second point: MFA is largely ineffective against this technique once initial access has been obtained, because authentication can be made directly to a Domain Controller over NTLM (14), which does not support it. The guidance recommends disabling NTLM and, where that is not possible, enabling LDAP (15) channel binding, extended protection for authentication and SMB (16) signing. 

 
 
 
 Event Source Signal 
 
 
 2889 Domain Controllers Unsigned LDAP bind, one per attempt when the spray runs over LDAP 
 4624 Domain Controllers Successful logon; near-simultaneity with 4625 events marks a successful attempt

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Second point: MFA is largely ineffective against this technique once initial access has be".

**The badPasswordTime attribute complements these events: if several user objects share the same date and time of last failure, or very close values, spraying is likely.**

n failure over SMB, the default protocol of common tools 
 4648 Source workstation or server Logon with explicit credentials; absent if the actor tunnels in from their own infrastructure 
 4740 Domain Controllers Account lockout; several lockouts close together are an indicator 
 4771 Domain Controllers Kerberos pre-authentication failure, with Failure Code 0x18 for an incorrect password 
 
 
 

 The badPasswordTime attribute complements these events: if several user objects share the same date and time of last failure, or very close values, spraying is likely. On the mitigation side, the guidance calls for passwords of at least 30 characters for local administrator, service and break glass accounts, managed through Local Administrator Password Solution, LAPS (17), where possible; four random words and at least 15 characters for single-factor authentication; lockout after at most five failed attempts, except for break glass accounts; randomly generated

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The badPasswordTime attribute complements these events: if several user objects share the ".

**The only approach proposed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object.**

962486, released in 2014 under bulletin MS14-025, removed the ability to create them but did not remove existing cpasswords, whose deletion remains a manual step never carried out in many environments. 

 The guidance is categorical about detection: there is no effective method. There are too many ways to reach SYSVOL and the directory is read constantly as part of normal group policy processing. The only approach proposed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object. 

 Mitigation is simple and carries no operational cost: remove all GPP passwords and apply patch 2962486. 

 AD CS compromise 

 AD CS implements Microsoft’s public key infrastructure. A misconfigured certificate template opens a direct escalation route. The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The only approach proposed is to place a canary GPP password belonging to a user”) does not occur under a test that isolates that control.

**The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval.**

posed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object. 

 Mitigation is simple and carries no operational cost: remove all GPP passwords and apply patch 2962486. 

 AD CS compromise 

 AD CS implements Microsoft’s public key infrastructure. A misconfigured certificate template opens a direct escalation route. The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval. Any user object can then request a certificate on behalf of a privileged object and authenticate as it. 

 The resulting certificate remains valid even if the impersonated object changes its password. It is invalidated only by expiry or revocation, and revocation is not systematically performed during incident response. Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The configuration known as ESC1 combines four conditions: enrolment rights open to user ob".

**Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not detailed in the guidance, which refers readers to work by SpecterOps, Mandiant and Microsoft.**

alternative name, SAN (22), and the absence of certificate manager approval. Any user object can then request a certificate on behalf of a privileged object and authenticate as it. 

 The resulting certificate remains valid even if the impersonated object changes its password. It is invalidated only by expiry or revocation, and revocation is not systematically performed during incident response. Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not detailed in the guidance, which refers readers to work by SpecterOps, Mandiant and Microsoft. 

 AD CS auditing is not enabled by default. Object access auditing for Certificate Services must be enabled under Advanced Audit Policy Configuration, then every available option must be selected on the Auditing tab in the certificate authority properties. Once collection is in place, nine events are usable. 

 
 
 
 Event Source Signal 
 
 
 39 Domain Controllers No strong certificate mapping f

*Disproof:* Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not de”) does not occur under a test that isolates that control.

**The hashes obtained are either cracked or replayed directly in a Pass-the-Hash, since NTLM accepts the hash as a valid authentication token.**

Replicating Directory Changes, Replicating Directory Changes All or Replicating Directory Changes in Filtered Set permissions, or GenericAll or AllExtendedRights on the domain root object. By default those rights belong to the Enterprise Admins and Domain Admins groups and to the Administrators group on Domain Controllers. The prime target is the KRBTGT object, a precondition for a Golden Ticket. The hashes obtained are either cracked or replayed directly in a Pass-the-Hash, since NTLM accepts the hash as a valid authentication token. 

 The guidance flags a preparatory variant: enable reversible encryption storage on the target objects, wait for their next password change, then run DCSync to retrieve the cleartext passwords. This manoeuvre defeats complexity requirements and removes the cracking step altogether. 

 Detection has been rebuilt. The now preferred method rests on auditing the remote procedure calls, RPC (24), ass

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The hashes obtained are either cracked or replayed directly in a Pass-the-Hash, since NTLM".

**AS-REP roasting applies to user objects configured not to require Kerberos pre-authentication.**

PN; create them as group Managed Service Accounts, gMSA (11), which enforce a 120-character password on automatic rotation, or failing that a password of at least 30 characters, unique and managed; grant them the minimum privileges needed and keep them out of highly privileged groups; enable AES (12) encryption, since Active Directory uses RC4 by default for service tickets. 

 AS-REP Roasting 

 The variant applies to user objects configured not to require Kerberos pre-authentication. The ticket granting ticket, TGT (13), is then returned in the authentication server response, encrypted with the password hash, and cracks in the same way. That configuration exists only to support systems older than Kerberos version 5. 

 Detection rests on event 4768, generated on a TGT request, with the same volume logic over a short window. Event 4625 adds to it: AS-REP Roasting can be execut

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The variant applies to user objects configured not to require Kerberos pre-authe”) does not occur under a test that isolates that control.

**A canary GPP password for a user object that should never be used is the proposed detection approach.**

962486, released in 2014 under bulletin MS14-025, removed the ability to create them but did not remove existing cpasswords, whose deletion remains a manual step never carried out in many environments. 

 The guidance is categorical about detection: there is no effective method. There are too many ways to reach SYSVOL and the directory is read constantly as part of normal group policy processing. The only approach proposed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object. 

 Mitigation is simple and carries no operational cost: remove all GPP passwords and apply patch 2962486. 

 AD CS compromise 

 AD CS implements Microsoft’s public key infrastructure. A misconfigured certificate template opens a direct escalation route. The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The only approach proposed is to place a canary GPP password belonging to a user”) does not occur under a test that isolates that control.

**Requiring Kerberos pre-authentication on all user objects is the single mitigating control for AS-REP roasting.**

entication setting. 

 
 Point of caution 
 Table 2 of the guidance places the encryption type observation in the row for event 4768, but its text refers twice to event 4769. Since the TGT request is event 4768, that is the identifier on which the Ticket Encryption Type field must be filtered for AS-REP Roasting. A rule written by copying the text of the guidance would watch the wrong event. 
 

 There is a single mitigating control: require Kerberos pre-authentication on all user objects. For the rare cases where it must be waived, the guidance calls for minimum privileges, exclusion from highly privileged groups, and a password of at least 30 characters for service accounts and at least 15 characters for users. 

 Password spraying 

 Password spraying tries a single password, or a small set of passwords, against a wide list of user objects, staying below the lockout threshold. T

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“There is a single mitigating control: require Kerberos pre-authentication on all”) does not occur under a test that isolates that control.

**Twelve additional certificate-template password-attack configurations ESC2 through ESC13 exist beyond ESC1.**

alternative name, SAN (22), and the absence of certificate manager approval. Any user object can then request a certificate on behalf of a privileged object and authenticate as it. 

 The resulting certificate remains valid even if the impersonated object changes its password. It is invalidated only by expiry or revocation, and revocation is not systematically performed during incident response. Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not detailed in the guidance, which refers readers to work by SpecterOps, Mandiant and Microsoft. 

 AD CS auditing is not enabled by default. Object access auditing for Certificate Services must be enabled under Advanced Audit Policy Configuration, then every available option must be selected on the Auditing tab in the certificate authority properties. Once collection is in place, nine events are usable. 

 
 
 
 Event Source Signal 
 
 
 39 Domain Controllers No strong certificate mapping f

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not de”) does not occur under a test that isolates that control.

**The badPasswordTime attribute complements these events: if several user objects share the same date and time of last failure, or very close values, spraying is likely.**

n failure over SMB, the default protocol of common tools 
 4648 Source workstation or server Logon with explicit credentials; absent if the actor tunnels in from their own infrastructure 
 4740 Domain Controllers Account lockout; several lockouts close together are an indicator 
 4771 Domain Controllers Kerberos pre-authentication failure, with Failure Code 0x18 for an incorrect password 
 
 
 

 The badPasswordTime attribute complements these events: if several user objects share the same date and time of last failure, or very close values, spraying is likely. On the mitigation side, the guidance calls for passwords of at least 30 characters for local administrator, service and break glass accounts, managed through Local Administrator Password Solution, LAPS (17), where possible; four random words and at least 15 characters for single-factor authentication; lockout after at most five failed attempts, except for break glass accounts; randomly generated

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The badPasswordTime attribute complements these events: if several user objects ”) does not occur under a test that isolates that control.

**Event 4625 adds to it: AS-REP Roasting can be executed before any authentication, without a valid user object, which produces a logon failure while the ticket is still issued.**

nfigured not to require Kerberos pre-authentication. The ticket granting ticket, TGT (13), is then returned in the authentication server response, encrypted with the password hash, and cracks in the same way. That configuration exists only to support systems older than Kerberos version 5. 

 Detection rests on event 4768, generated on a TGT request, with the same volume logic over a short window. Event 4625 adds to it: AS-REP Roasting can be executed before any authentication, without a valid user object, which produces a logon failure while the ticket is still issued. Correlating 4625 with 4768 establishes whether the technique was executed in the context of a valid user object. Events 4738 and 5136 record changes to the pre-authentication setting. 

 
 Point of caution 
 Table 2 of the guidance places the encryption type observation in the row for event 4768, but its text refers twice to event 4769. Since the TGT request is event 4768, that is the identifier

*Disproof:* Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Event 4625 adds to it: AS-REP Roasting can be executed before any authentication”) does not occur under a test that isolates that control.

**Password spraying succeeds where password brute force fails because it inverts the two axes — one password against many accounts — so per-account lockout thresholds never trigger while the total attempt count stays high.**

The reason spraying works is arithmetic about how the control is written. Account lockout counts failed attempts per account, so trying many passwords against one account trips it and trying one password against many accounts does not. A spray run is therefore invisible to a per-account threshold and visible only as a many-accounts-one-password pattern, or as a low per-account rate sustained for days — which is why throttling to avoid alerting thresholds is part of the technique rather than an afterthought. Two operational consequences: lockout is not an effective control against spraying at all, and alerting must be built on the cross-account view (distinct accounts failing from one source in a window) rather than the per-account view. Defence in depth is multi-factor, which defeats the technique because the sprayed password is only one of the required factors.

*Disproof:* If a spray-shaped run (one password, many distinct accounts, below per-account lockout) produces no successful authentication and every account still enforces multi-factor, then the technique found nothing and must not be reported as a compromise.

**Management services over commonly used ports are the typical targets when password spraying, so enumeration should prioritize those services before testing authentication resistance.**

Management services are the primary targets because they historically use the weakest lockout and alerting. Test procedure: record the list of management services reachable on the target as the baseline, then test the identical low-rate guess sequence against each service and compare the authentication responses against the baseline and against a non-management service with the same guesses as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when management services respond identically to the non-management control service and no service accepts the shared guesses, so they are not distinguishable spray targets The distinguishing check is the authentication responses for management services versus the authentication responses for the non-management control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.**

Public-facing validation is the yield condition, because public endpoints accept guesses from anywhere. Test procedure: record the authentication response of a parked test endpoint as the baseline, then test the identical shared password sequence against the public authentication endpoint and compare the success responses against the baseline and against an internal-only endpoint with the same guesses as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Variations

**Credential stuffing is a variant where previously breached username-password pairs are tried against a service in bulk.**

Mechanism: credential stuffing uses breached credential pairs against a service, so bulk login attempts with breached pairs that succeed prove stuffing. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when breached credential pairs are rejected and the service requires MFA for those accounts.

**A password spraying variant targets management services on commonly used ports, so spraying a small password list against those services can find a valid credential on the network.**

The sub-form is spraying against management services: typically, management services over commonly used ports are used when password spraying, so the probe sprays the password list against those ports and compares authenticated sessions with a baseline port that is not a management service, verifying the variant when spraying authenticates to a management service. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so spraying authenticates to no management service and matches the baseline, showing the services are not sprayable.

**A password spraying variant tries one common password against many accounts, so a single password that matches the domain complexity policy can compromise accounts without triggering per-account lockouts.**

The sub-form is password spraying: password spraying uses one password or a small list of commonly used passwords that may match the complexity policy, and logins are attempted with that password against many accounts to avoid account lockouts. The probe tries a common password across multiple accounts and compares the successful logons with a single-account brute-force baseline, verifying the variant when the sprayed password authenticates on at least one account without lockout. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the sprayed password authenticates on no account and matches the baseline failure, showing spraying does not compromise accounts.

**Password spraying conducted from a distributed cluster scales across many source networks at once, so per-source rate limiting on one address does not stop a distributed spray.**

Distribution is a distinct sub-form because the per-source threshold is never reached by any one source. Test procedure: record the authentication response for guesses from a single source address as the baseline, then distribute the identical low-rate guesses across several source addresses and compare the success and alerting responses against the baseline and against a single-source burst as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when distributed guesses are alerted at the same aggregate rate as the single-source burst control, so distributing sources does not scale past per-source limiting The distinguishing check is the aggregate alerting response for distributed guesses versus the alerting response for the single-source burst control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A low-volume spray attempt keeps each account under its lockout threshold by testing very few guesses per account, so lockout counters per account stay green while the password search continues.**

Low volume per account is a distinct sub-form because the lockout that stops brute force never trips. Test procedure: record the lockout state of test accounts before any guesses as the baseline, then perform a low-volume sequence of guesses across the accounts and compare the lockout state after the sequence against the baseline and against a concentrated brute force against one account as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the low-volume sequence locks accounts at the same count as the concentrated brute force control, so per-account volume does not stay below the lockout threshold The distinguishing check is the lockout state after the low-volume sequence versus the lockout state after the concentrated brute force control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.password_attacks.auto.01` — password_attacks: observe, exercise, confirm (goal: `Establish, exercise and confirm a password_attacks condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.**

Discard when a single account authenticated during the run: spraying is defined as trying a few passwords against a set of usernames to stay under the lockout threshold, so one hit proves nothing about breadth. It survives when the same password succeeded on multiple accounts, or when shared badPasswordTime values show the pattern.

*Disproof:* Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.

**Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.**

Discard when the report cites only that a spray was executed against the domain: spraying deliberately uses one password per account so no account locks, which is the technique's design and not a policy failure. It survives when accounts actually locked out or a real weak password was recovered.

*Disproof:* Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
**Hypothesis:** One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.
- Invalidated by: Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
- **Rejection rule:** One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.

**Hypothesis:** Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.
- Invalidated by: Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
- **Rejection rule:** Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.

**Hypothesis:** A password policy with no lockout proves brute force will succeed
- Invalidated by: the source was throttled and later attempts were rejected, so the absence of account lockout did not leave brute force open
- **Rejection rule:** a password policy without lockout is not proof of brute force success; require repeated attempts to actually remain unthrottled

**Hypothesis:** One weak password found proves the whole directory is weak
- Invalidated by: the weak password belonged to a single low-privilege test account and no other account shared it, so the directory as a whole was not shown weak
- **Rejection rule:** one weak password is not a directory-wide weakness; require the weakness to be shown on accounts of the privilege claimed

## Validation

**A single commonly used password is tried against many accounts to acquire valid credentials, so one success across a large account set with the same password is the spray confirmation.**

One password across many accounts is the validation signature, because the sharing of the password is what separates spraying from brute force. Test procedure: record the authentication response for one account with a unique password as the baseline, then test the same common password against a set of test accounts and compare the success count against the baseline and against unique passwords per account as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when no account succeeds with the shared password and the success count matches the unique-password baseline, so the password was not validated across the account set The distinguishing check is the success count for the shared password across the account set versus the success count for unique passwords per account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Brute force password attack is proved by repeated login attempts with many passwords against one account until a successful authentication occurs.**

Mechanism: brute force tries many passwords against a single account in sequence, so repeated attempts that eventually succeed prove brute force. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when repeated login attempts trigger account lockout or MFA before any password succeeds.

**Password spraying is proved by trying a small list of common passwords against many accounts and observing a successful authentication.**

Mechanism: password spraying tries a few common passwords against many accounts to avoid lockout, so a spray that succeeds proves the password attack. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when spraying a small common password list against many accounts returns no successful authentication and accounts lock after few attempts.

**Password spraying is detected by correlating failed authentications across many accounts that share a narrow time window and a common source, not by a single failed logon.**

A spray is a pattern across the account population, not a property of one authentication. The technique tries one password, or a small set, against many user objects while staying below the lockout threshold, which produces a cluster of failures across different accounts rather than repeated failures against one account. The test should group failed logons by source address, password, and time window, then compare the affected account count with the domain lockout policy. A single failed logon is noise; repeated failures against one account are brute force; a broad, low-volume cluster from one source is the spray signature.

*Disproof:* The spray finding fails when the failures involve only one account, when each account is tried with many different passwords, or when the failed events have no common source or narrow time window.

**Weak password policy is proved by setting a password that meets the policy but is a common password, and observing it is accepted.**

Mechanism: a weak password policy accepts common passwords, so setting a common password that the policy accepts proves the policy is weak. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when a common password is rejected for being in a breached or dictionary list and the policy requires a strong password.

**Password spraying is deliberately throttled to stay below detection thresholds, so a test that fires many guesses from one account in seconds proves nothing about spray resistance.**

Deliberate throttling is the defining behaviour, because staying under the threshold is what makes spraying viable. Test procedure: record the authentication response for a single valid login as the baseline, then attempt one guess per account across many accounts at a low rate and compare the success and lockout responses against the baseline and against a concentrated burst against one account as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the throttled attempt triggers lockout or alerting at the same point as the concentrated burst control, so the spray does not stay below detection thresholds The distinguishing check is the lockout and alerting response for the throttled spray versus the lockout response for the concentrated burst against one account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-powerview>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1110/003/>
- **blog.marcfredericgomez.com** (writeup)
  - <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **blog.sonarsource.com** (research)
  - <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/943.html>
- **ired.team** (writeup)
  - <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **pentestlab.blog** (writeup)
  - <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/movement/credentials/bruteforcing/spraying>
- **ttp.parzival.sh** (cheatsheet)
  - <https://ttp.parzival.sh/pentesting/infrastructure/active-directory/password-spraying>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
