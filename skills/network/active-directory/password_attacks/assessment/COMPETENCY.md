# Methodology — Password Attacks against Active Directory

> Derived from 27 verified items. Regenerate with `python -m wks.methodgen --class password_attacks --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.

**References.** CWE-521

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Management services over commonly used ports are the typical targets when password spraying, so enumeration should prioritize those services before testing authentication resistance.**

Management services are the primary targets because they historically use the weakest lockout and alerting. Test procedure: record the list of management services reachable on the target as the baseline, then test the identical low-rate guess sequence against each service and compare the authentication responses against the baseline and against a non-management service with the same guesses as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when management services respond identically to the non-management control service and no service accepts the shared guesses, so they are not distinguishable spray targets The distinguishing check is the authentication responses for management services versus the authentication responses for the non-management control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1110/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/)

**Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.**

Public-facing validation is the yield condition, because public endpoints accept guesses from anywhere. Test procedure: record the authentication response of a parked test endpoint as the baseline, then test the identical shared password sequence against the public authentication endpoint and compare the success responses against the baseline and against an internal-only endpoint with the same guesses as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1110/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/)

**Password spraying succeeds where password brute force fails because it inverts the two axes — one password against many accounts — so per-account lockout thresholds never trigger while the total attempt count stays high.**

The reason spraying works is arithmetic about how the control is written. Account lockout counts failed attempts per account, so trying many passwords against one account trips it and trying one password against many accounts does not. A spray run is therefore invisible to a per-account threshold and visible only as a many-accounts-one-password pattern, or as a low per-account rate sustained for days — which is why throttling to avoid alerting thresholds is part of the technique rather than an afterthought. Two operational consequences: lockout is not an effective control against spraying at all, and alerting must be built on the cross-account view (distinct accounts failing from one source in a window) rather than the per-account view. Defence in depth is multi-factor, which defeats the technique because the sprayed password is only one of the required factors.

- *Disproof:* If a spray-shaped run (one password, many distinct accounts, below per-account lockout) produces no successful authentication and every account still enforces multi-factor, then the technique found nothing and must not be reported as a compromise.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1110/003/); [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/)

**Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.**

This can be used to create an oracle that can tell whether a token begins with a certain sequence of characters or not. When the query matches a user, the server’s password policy is returned, but when it does not return any result the method returns an error. An attacker can repeatedly make guesses and observe the oracle’s response to see if our guess was correct, until the whole token is known. Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password. This enables access to more attack surface because authenticated users, while having no special privileges, can use a lot more of Rocket.Chat’s features. NoSQL Injection #2: Elevating Privileges Taking over a user account with the previously described NoSQL injection was noisy: the user got a password reset email, was logged out, and cannot log in because the password was changed. If that happens

- *Disproof:* Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.
- *Evidence:* high_confidence — [blog.sonarsource.com](https://blog.sonarsource.com/nosql-injections-in-rocket-chat/); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/943.html)

**AS-REP roasting applies to user objects configured not to require Kerberos pre-authentication.**

PN; create them as group Managed Service Accounts, gMSA (11), which enforce a 120-character password on automatic rotation, or failing that a password of at least 30 characters, unique and managed; grant them the minimum privileges needed and keep them out of highly privileged groups; enable AES (12) encryption, since Active Directory uses RC4 by default for service tickets. 

 AS-REP Roasting 

 The variant applies to user objects configured not to require Kerberos pre-authentication. The ticket granting ticket, TGT (13), is then returned in the authentication server response, encrypted with the password hash, and cracks in the same way. That configuration exists only to support systems older than Kerberos version 5. 

 Detection rests on event 4768, generated on a TGT request, with the same volume logic over a short window. Event 4625 adds to it: AS-REP Roasting can be execut

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The variant applies to user objects configured not to require Kerberos pre-authe”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**Twelve additional certificate-template password-attack configurations ESC2 through ESC13 exist beyond ESC1.**

alternative name, SAN (22), and the absence of certificate manager approval. Any user object can then request a certificate on behalf of a privileged object and authenticate as it. 

 The resulting certificate remains valid even if the impersonated object changes its password. It is invalidated only by expiry or revocation, and revocation is not systematically performed during incident response. Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not detailed in the guidance, which refers readers to work by SpecterOps, Mandiant and Microsoft. 

 AD CS auditing is not enabled by default. Object access auditing for Certificate Services must be enabled under Advanced Audit Policy Configuration, then every available option must be selected on the Auditing tab in the certificate authority properties. Once collection is in place, nine events are usable. 

 
 
 
 Event Source Signal 
 
 
 39 Domain Controllers No strong certificate mapping f

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not de”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**Requiring Kerberos pre-authentication on all user objects is the single mitigating control for AS-REP roasting.**

entication setting. 

 
 Point of caution 
 Table 2 of the guidance places the encryption type observation in the row for event 4768, but its text refers twice to event 4769. Since the TGT request is event 4768, that is the identifier on which the Ticket Encryption Type field must be filtered for AS-REP Roasting. A rule written by copying the text of the guidance would watch the wrong event. 
 

 There is a single mitigating control: require Kerberos pre-authentication on all user objects. For the rare cases where it must be waived, the guidance calls for minimum privileges, exclusion from highly privileged groups, and a password of at least 30 characters for service accounts and at least 15 characters for users. 

 Password spraying 

 Password spraying tries a single password, or a small set of passwords, against a wide list of user objects, staying below the lockout threshold. T

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“There is a single mitigating control: require Kerberos pre-authentication on all”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords.**

crosoft Entra Connect compromise 

 Microsoft Entra Connect synchronises Active Directory with Microsoft Entra ID. The default configuration, password hash synchronisation, PHS (30), creates two objects: a user object in Active Directory prefixed MSOL, and an object in Entra ID prefixed Sync. The MSOL object holds replication permissions, which is to say exactly the permissions a DCSync requires. The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords. 

 Administrative access to a Microsoft Entra Connect server allows the cleartext passwords of both objects to be extracted, notably with AADInternals. The first yields the hashes of the whole directory, the second allows the password of an object holding the Global Administrator role to be set, and therefore full control of the cloud estate. The other common configuration, pass-through authentic

- *Disproof:* Refuted when the Sync object lacks the Directory Synchronisation Accounts permissions and cannot create, modify, delete user objects or set passwords. Settle it by using the Sync account to attempt each operation against a test object; if the operations are denied, the role does not grant those rights.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-powerview); [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md)

**A canary GPP password for a user object that should never be used is the proposed detection approach.**

962486, released in 2014 under bulletin MS14-025, removed the ability to create them but did not remove existing cpasswords, whose deletion remains a manual step never carried out in many environments. 

 The guidance is categorical about detection: there is no effective method. There are too many ways to reach SYSVOL and the directory is read constantly as part of normal group policy processing. The only approach proposed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object. 

 Mitigation is simple and carries no operational cost: remove all GPP passwords and apply patch 2962486. 

 AD CS compromise 

 AD CS implements Microsoft’s public key infrastructure. A misconfigured certificate template opens a direct escalation route. The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables

- *Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The only approach proposed is to place a canary GPP password belonging to a user”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [pentestlab.blog](https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/)

**Credential Stuffing at Scale: Automated injection of breached username/password pairs against authentication endpoints. Success rates of 0.1-2% typical for large datasets.**

Credential stuffing leverages billions of credentials from prior breaches (Collections #1-5, COMB, etc.). Modern tooling (Sentry MBA, SNIPR, OpenBullet) enables distributed attacks with CAPTCHA bypass, header rotation, and residential proxy integration. Detection evasion includes rate limit distribution across IP ranges, JA3 fingerprint randomization, and behavioral mimicry. Mitigation requires MFA, device fingerprinting, and credential screening against known breaches (HIBP API).


References:
- OWASP Credential Stuffing: https://owasp.org/www-community/attacks/Credential_stuffing (accessed 2026-12-05)
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html (accessed 2026-12-05)


Key Quotes:
- Credential stuffing is the automated injection of breached username/password pairs in order to fraudulently gain access to user accounts.
- Success rates typically range from 0.1% to 2% depending on the target and credential quality.


Evidence:
Tool output: httpx + ffuf + custom wordlists
Reproduction: Test with known breached credentials against login endpoint; measure success rate and lockout behavior

- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [owasp.org](https://owasp.org/www-community/attacks/Credential_stuffing); [tool_output](local://tool_output)

**Kerberos Pre-Authentication Attacks (AS-REP Roasting): Requesting AS-REP for accounts with pre-authentication disabled yields encrypted TGTs crackable offline.**

When 'Do not require Kerberos preauthentication' is set on a user account (UF_DONT_REQUIRE_PREAUTH), the KDC returns an AS-REP encrypted with the user's RC4-HMAC key (derived from password) without requiring a timestamp encrypted with that key. This allows offline brute-force of the password. Tool: Rubeus 'asreproast' module. Detection: Event ID 4768 with pre-auth type 0. Remediation: Ensure all accounts require pre-auth (default in AD since 2008).


References:
- Rubeus - Kerberos Attack Toolkit: https://github.com/GhostPack/Rubeus (accessed 2026-12-05)
- SpecterOps Kerberos Pre-auth: https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8 (accessed 2026-12-05)


Key Quotes:
- Accounts with pre-authentication disabled allow anyone to request an AS-REP encrypted with the user's key.
- This enables offline password cracking without triggering account lockout.


Evidence:
Tool output: Rubeus.exe asreproast /format:hashcat
Reproduction: Find accounts with UF_DONT_REQUIRE_PREAUTH, request AS-REP, crack with hashcat mode 18200

- *Evidence:* high_confidence — [github.com](https://github.com/GhostPack/Rubeus); [posts.specterops.io](https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8); [tool_output](local://tool_output)

**NTLM Relay for Password Hash Capture: Relaying NTLM authentication to capture NetNTLMv2 hashes for offline cracking or relay attacks.**

NTLM relay attacks capture NetNTLMv2 challenge-response hashes by positioning between client and server. Vectors: LLMNR/NBT-NS poisoning (Responder), WPAD, MITM6 (IPv6), PetitPotam (EFSRPC coercion), PrinterBug (SpoolSample). Captured hashes cracked with hashcat mode 5600 (NetNTLMv2) or relayed directly to SMB/LDAP/HTTP for authentication. Tools: Responder, ntlmrelayx.py (impacket), mitm6, PetitPotam. Mitigation: Disable LLMNR/NBT-NS, enable SMB signing, EPA for LDAP, disable Web Proxy Auto-Discovery.


References:
- Impacket - ntlmrelayx.py: https://github.com/secureauthcorp/impacket (accessed 2026-12-05)
- Responder - LLMNR/NBT-NS Poisoning: https://github.com/lgandx/Responder (accessed 2026-12-05)


Key Quotes:
- NTLM relay captures NetNTLMv2 hashes which can be cracked offline or relayed for authentication.
- PetitPotam and PrinterBug coerce domain controllers to authenticate to attacker-controlled hosts.


Evidence:
Tool output: Responder + ntlmrelayx.py + hashcat -m 5600
Reproduction: Run Responder, coerce auth with PetitPotam, capture hashes, crack or relay

- *Evidence:* high_confidence — [github.com](https://github.com/lgandx/Responder); [tool_output](local://tool_output)

**Active Directory Password Policy Exploitation: Leveraging fine-grained password policies (FGPP), password history, and complexity requirements for targeted attacks.**

AD enforces password policies via Default Domain Policy and FGPP (PSOs). FGPP applies to users/groups via msDS-PSOAppliesTo. Attack vectors: 1) Password history bypass - users rotate through N+1 passwords; 2) Minimum age bypass - immediate change after admin reset; 3) Complexity requirements predictable patterns (CompanyName2024!, SeasonYear!); 4) Reversible encryption (Store passwords using reversible encryption) enables plaintext retrieval via DCSync. Tools: PowerView Get-DomainPasswordPolicy, CrackMapExec --password-policy, secretsdump.py for DCSync.


References:
- Microsoft FGPP Documentation: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100- (accessed 2026-12-05)
- PowerView AD Recon: https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1 (accessed 2026-12-05)


Key Quotes:
- Fine-grained password policies allow different policies for different user groups within the same domain.
- Reversible encryption policy allows password retrieval in plaintext via DCSync.


Evidence:
Tool output: CrackMapExec --password-policy + secretsdump.py
Reproduction: Query domain password policy, check for FGPP, test reversible encryption via DCSync

- *Evidence:* supported — [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-); [tool_output](local://tool_output)

**Password Spraying Against Active Directory: Low-and-slow authentication attempts using common passwords across many usernames to avoid account lockout thresholds.**

Password spraying tries few common passwords (Password1, Welcome1, Company2024!) against many valid usernames. AD default lockout threshold is typically 5-10 failed attempts with 30-min observation window. Tools: Spray365 (O365), Kerbrute (Kerberos), Ruler (Exchange/Autodiscover), MSOLSpray (Azure AD). Critical: enumerate valid usernames first via Kerberos pre-auth (AS-REQ), LDAP bind, or O365 user enumeration. Optimal spray: 1 password per 30-60 min per account.


References:
- SpecterOps Password Spraying: https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8 (accessed 2026-12-05)
- Kerbrute - Kerberos Pre-auth User Enumeration: https://github.com/ROPnOP/kerbrute (accessed 2026-12-05)


Key Quotes:
- Password spraying attempts to authenticate with a small set of common passwords against a large set of usernames.
- The key is to stay below the account lockout threshold - typically 5 failed attempts within 30 minutes.


Evidence:
Tool output: kerbrute spray + Spray365
Reproduction: Enumerate valid users via Kerberos pre-auth, then spray 1-3 common passwords per account with 30-min delays

- *Evidence:* supported — [github.com](https://github.com/ROPnOP/kerbrute); [posts.specterops.io](https://posts.specterops.io/password-spraying-other-attack-techniques-11b0c2b5e5e8); [tool_output](local://tool_output)

## 2. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A single commonly used password is tried against many accounts to acquire valid credentials, so one success across a large account set with the same password is the spray confirmation.**

One password across many accounts is the validation signature, because the sharing of the password is what separates spraying from brute force. Test procedure: record the authentication response for one account with a unique password as the baseline, then test the same common password against a set of test accounts and compare the success count against the baseline and against unique passwords per account as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when no account succeeds with the shared password and the success count matches the unique-password baseline, so the password was not validated across the account set The distinguishing check is the success count for the shared password across the account set versus the success count for unique passwords per account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1110/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/)

## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.**

Discard when a single account authenticated during the run: spraying is defined as trying a few passwords against a set of usernames to stay under the lockout threshold, so one hit proves nothing about breadth. It survives when the same password succeeded on multiple accounts, or when shared badPasswordTime values show the pattern.

- *Disproof:* Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/credentials/bruteforcing/spraying)

**Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.**

Discard when the report cites only that a spray was executed against the domain: spraying deliberately uses one password per account so no account locks, which is the technique's design and not a policy failure. It survives when accounts actually locked out or a real weak password was recovered.

- *Disproof:* Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
- *Evidence:* high_confidence — [pentestlab.blog](https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/); [ttp.parzival.sh](https://ttp.parzival.sh/pentesting/infrastructure/active-directory/password-spraying)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
