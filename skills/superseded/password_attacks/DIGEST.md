<!-- GENERATED from db/wks.db — do not edit -->
# Password Attacks against Active Directory

> surface: `ad` · CWE: CWE-521 · OWASP: —
> maturity: **mature** — 30 items, 26 supported, 6 FP rules, 1 chains

Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.

**Aliases:** password spraying, spray, password attack, password quality, credential stuffing, password reuse, lockout evasion

## Technique

- **Management services over commonly used ports are the typical targets when password spraying, so enumeration should prioritize those services before testing authentication resistance.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when management services respond identically to the non-management control service and no service accepts the shared guesses, so they are not distinguishable spray targets The distinguishing check is the authentication responses for management services versus the authentication responses for the non-management control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **Password spraying against publicly facing services is used to validate credentials at scale, so internet-facing authentication endpoints are the highest-yield spray targets.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the public endpoint rejects the shared guesses identically to the internal-only control and yields no successes, so it is not a credential validation target The distinguishing check is the success responses for the public endpoint versus the success responses for the internal-only control endpoint with identical guesses If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **Password spraying succeeds where password brute force fails because it inverts the two axes — one password against many accounts — so per-account lockout thresholds never trigger while the total attempt count stays high.**  
  `high_confidence` · score 0.874 · disproved by: If a spray-shaped run (one password, many distinct accounts, below per-account lockout) produces no successful authentication and every account still enforces multi-factor, then the technique found nothing and must not be reported as a compromise.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Exploitation of this vulnerability works like this: an attacker requests a password reset for a user using their email address, uses the oracle to leak the newly created token, and finally uses that token to change the user’s password.**  
  `high_confidence` · score 0.857 · disproved by: Refuted when requesting a password reset for a user does not create a token or does not leak it via the oracle, so the attacker cannot recover the reset token and change the password. Settle it by triggering a reset and probing the oracle with guessed token prefixes; if no token is issued or the oracle does not distinguish correct from incorrect guesses, the exploitation chain fails.
  sources: <https://cwe.mitre.org/data/definitions/943.html> · <https://blog.sonarsource.com/nosql-injections-in-rocket-chat/>
- **AS-REP roasting applies to user objects configured not to require Kerberos pre-authentication.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The variant applies to user objects configured not to require Kerberos pre-authe”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Twelve additional certificate-template password-attack configurations ESC2 through ESC13 exist beyond ESC1.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not de”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Requiring Kerberos pre-authentication on all user objects is the single mitigating control for AS-REP roasting.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“There is a single mitigating control: require Kerberos pre-authentication on all”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **The Sync object holds the Directory Synchronisation Accounts role, which lets it create, modify and delete user objects and set passwords.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when the Sync object lacks the Directory Synchronisation Accounts permissions and cannot create, modify, delete user objects or set passwords. Settle it by using the Sync account to attempt each operation against a test object; if the operations are denied, the role does not grant those rights.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>
- **A canary GPP password for a user object that should never be used is the proposed detection approach.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The only approach proposed is to place a canary GPP password belonging to a user”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
- **The badPasswordTime attribute complements these events: if several user objects share the same date and time of last failure, or very close values, spraying is likely.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The badPasswordTime attribute complements these events: if several user objects ”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Kerberos Pre-Authentication Attacks (AS-REP Roasting): Requesting AS-REP for accounts with pre-authentication disabled yields encrypted TGTs crackable offline.**  
  `high_confidence` · score 0.7575
  sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://tool_output>
- **NTLM Relay for Password Hash Capture: Relaying NTLM authentication to capture NetNTLMv2 hashes for offline cracking or relay attacks.**  
  `high_confidence` · score 0.735
  sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
- **Active Directory Password Policy Exploitation: Leveraging fine-grained password policies (FGPP), password history, and complexity requirements for targeted attacks.**  
  `supported` · score 0.7075
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://tool_output>

## Test

- **Brute force password attack is proved by repeated login attempts with many passwords against one account until a successful authentication occurs.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when repeated login attempts trigger account lockout or MFA before any password succeeds.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Password spraying is proved by trying a small list of common passwords against many accounts and observing a successful authentication.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when spraying a small common password list against many accounts returns no successful authentication and accounts lock after few attempts.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Weak password policy is proved by setting a password that meets the policy but is a common password, and observing it is accepted.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a common password is rejected for being in a breached or dictionary list and the policy requires a strong password.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Password spraying is deliberately throttled to stay below detection thresholds, so a test that fires many guesses from one account in seconds proves nothing about spray resistance.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the throttled attempt triggers lockout or alerting at the same point as the concentrated burst control, so the spray does not stay below detection thresholds The distinguishing check is the lockout and alerting response for the throttled spray versus the lockout response for the concentrated burst against one account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **Password spraying is detected by correlating failed authentications across many accounts that share a narrow time window and a common source, not by a single failed logon.**  
  `high_confidence` · score 0.8655 · disproved by: The spray finding fails when the failures involve only one account, when each account is tried with many different passwords, or when the failed events have no common source or narrow time window.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>

## Validation

- **A single commonly used password is tried against many accounts to acquire valid credentials, so one success across a large account set with the same password is the spray confirmation.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when no account succeeds with the shared password and the success count matches the unique-password baseline, so the password was not validated across the account set The distinguishing check is the success count for the shared password across the account set versus the success count for unique passwords per account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>

## Fp Rule

- **One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
  sources: <https://www.thehacker.recipes/ad/movement/credentials/bruteforcing/spraying> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
  sources: <https://ttp.parzival.sh/pentesting/infrastructure/active-directory/password-spraying> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>

## Variant

- **A password spraying variant tries one common password against many accounts, so a single password that matches the domain complexity policy can compromise accounts without triggering per-account lockouts.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the sprayed password authenticates on no account and matches the baseline failure, showing spraying does not compromise accounts.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Credential stuffing is a variant where previously breached username-password pairs are tried against a service in bulk.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when breached credential pairs are rejected and the service requires MFA for those accounts.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **Password spraying conducted from a distributed cluster scales across many source networks at once, so per-source rate limiting on one address does not stop a distributed spray.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when distributed guesses are alerted at the same aggregate rate as the single-source burst control, so distributing sources does not scale past per-source limiting The distinguishing check is the aggregate alerting response for distributed guesses versus the alerting response for the single-source burst control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **A low-volume spray attempt keeps each account under its lockout threshold by testing very few guesses per account, so lockout counters per account stay green while the password search continues.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the low-volume sequence locks accounts at the same count as the concentrated brute force control, so per-account volume does not stay below the lockout threshold The distinguishing check is the lockout state after the low-volume sequence versus the lockout state after the concentrated brute force control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **A password spraying variant targets management services on commonly used ports, so spraying a small password list against those services can find a valid credential on the network.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so spraying authenticates to no management service and matches the baseline, showing the services are not sprayable.
  sources: <https://attack.mitre.org/techniques/T1110/003/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>

## False-positive rules

- **Hypothesis:** A password policy with no lockout proves brute force will succeed
  - **Invalidated by:** the source was throttled and later attempts were rejected, so the absence of account lockout did not leave brute force open
  - **Rule:** a password policy without lockout is not proof of brute force success; require repeated attempts to actually remain unthrottled

- **Hypothesis:** One weak password found proves the whole directory is weak
  - **Invalidated by:** the weak password belonged to a single low-privilege test account and no other account shared it, so the directory as a whole was not shown weak
  - **Rule:** one weak password is not a directory-wide weakness; require the weakness to be shown on accounts of the privilege claimed

- **Hypothesis:** One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.
  - **Invalidated by:** Would be wrong where the single success landed on an account whose password was already known to the client, for example a documented test account.
  - **Rule:** One successful authentication during a spray is not a spraying finding; discard unless the same password hit many accounts.

- **Hypothesis:** Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.
  - **Invalidated by:** Would be wrong in a forest with no lockout policy configured at all, where the same spray becomes an unmitigated brute-force path.
  - **Rule:** Password spraying that stays under the lockout threshold is expected attack behaviour, not evidence that the password policy is weak.
