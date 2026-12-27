<!-- GENERATED from db/wks.db — do not edit -->
# Kerberos Authentication Weaknesses

> surface: `ad` · CWE: CWE-287 · OWASP: —
> maturity: **mature** — 29 items, 29 supported, 8 FP rules, 3 chains

Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.

**Aliases:** kerberoasting, kerberoast, asrep roasting, as-rep roasting, asreproasting, golden ticket, silver ticket, spn, service principal name, ticket forgery, tgs request, service ticket, krbtgt

## Signal

- **A single host receiving TGS-REP responses for numerous unique SPNs inside a short window is an early observable for Kerberoasting but is identical to legitimate service-ticket traffic.**  
  `high_confidence` · score 0.899 · disproved by: If the unique SPNs in the window resolve to a single known management or monitoring principal that is documented to service that SPN set on a schedule, then the fan-out is the agent's normal behaviour and the Kerberoasting hypothesis for that host is invalidated.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Technique

- **A Kerberos service ticket whose SPN is issued to an account with no interactive login (a service principal) is an offline password-cracking oracle when the KDC still protects it with RC4, because the ticket's encrypted part is keyed on the account password hash.**  
  `high_confidence` · score 0.9175 · disproved by: If the KDC refuses to issue service tickets to requesting users' RC4 (etype 23 is globally disabled), or every crackable ticket offline fails to recover the account password, then this class is not exploitable in this environment and the finding is a false positive.
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
- **An AD account with a service principal name set is requestable by any authenticated domain principal, and the returned ticket is encrypted with the account's own long-term key, so the SPN inventory is the precondition that makes offline key recovery a single request away.**  
  `high_confidence` · score 0.9015 · disproved by: If the domain enforces AES-only service tickets and the SPNs are all AES with long keys, or if no low-privilege principal holds a TGT at all, the request fails or the returned ticket is not crackable with the assumed key material, and the technique has no entry point.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
- **A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.**  
  `high_confidence` · score 0.8615 · disproved by: If enumeration returns no accounts with preauthentication disabled, or an AS-REQ without an encrypted timestamp is rejected with KDC_ERR_PREAUTH_REQUIRED for every account tested, then no AS-REP material exists and the attack has no precondition.
  sources: <https://attack.mitre.org/techniques/T1558/004/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.**  
  `high_confidence` · score 0.834 · disproved by: If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
  sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.**  
  `high_confidence` · score 0.8295 · disproved by: Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.
  sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
- **Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when Kerberos messages are shown not to authenticate users or provide service access, for example when the KDC does not issue TGT/TGS tickets and services do not accept Kerberos credentials. Settle it by observing a Kerberos AS-REQ/TGS-REQ exchange and the service ticket presentation; if no ticket is issued or accepted, the described behaviour does not occur.
  sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/> · <https://hackertarget.com/ssh-examples-tunnels/>
- **In June 2022 I found an interesting issue number 2310 with the handling of RC4 encryption that allowed you to authenticate as another user if you could either interpose on the Kerberos network traffic to and from the KDC or directly if the user was configured to disable typical pre-authentication requirements.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when the KDC negotiates AES instead of RC4 and rejects the downgraded encryption type, or when network capture shows the AS-REQ/REP exchange completes with AES keys only. Settle it by capturing Kerberos traffic and checking the encryption types on the TKT; if no RC4 downgrade occurs and authentication as another user fails despite interposition, the RC4 issue is not present.
  sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **Pass-the-Ticket (PtT) - Kerberos Ticket Reuse: Injecting stolen Kerberos TGT/TGS tickets into current session for authentication as another user.**  
  `high_confidence` · score 0.735
  sources: <https://adsecurity.org/?p=1640> · <https://github.com/GhostPack/Rubeus> · <local://tool_output>

## Test

- **A Kerberos test verifies a TGS service ticket request for an SPN by comparing the ticket response against a baseline account with no service principal name.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same TGS ticket issuance depends on SPN registration and ticket caching and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A Kerberos test verifies ticket cache reuse by comparing a service ticket request made with a cached ticket granting ticket against a baseline without the ticket.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the baseline request shows the same ticket granting ticket caching and ticket expiry behavior and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A Kerberos test verifies SPN registration on a service account by comparing a service ticket request against a baseline service that was never registered.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same SPN registration on the sign-in account and ticket composition and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
- **A Kerberos test verifies SPN host uniqueness by comparing service ticket responses across running instances against a baseline of a single registered instance.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same service principal name uniqueness per host and per instance and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
- **A Kerberos test verifies offline cracking of an encrypted TGS ticket by comparing a cracked service ticket against a baseline ticket issued for a strong password account.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the baseline request shows the same encryption of the service ticket with the service password hash and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A Kerberos test verifies kerberoasting by comparing a TGS service ticket response for an SPN against a baseline SPN with no service account.**  
  `high_confidence` · score 0.916 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates SPN enumeration from an actually crackable Kerberos service ticket.
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
- **AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.**  
  `high_confidence` · score 0.8715 · disproved by: If the account requires preauthentication, the KDC does not return a crackable AS-REP blob, so a failed AS-REQ is not evidence. An AS-REP is not a cracked password until the key is recovered.
  sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat>

## Fp Rule

- **The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.**  
  `high_confidence` · score 0.899 · disproved by: Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
- **Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.**  
  `high_confidence` · score 0.8715 · disproved by: If a per-client unique-SPN count computed with system SPNs excluded stays below threshold across the estate's normal traffic for a full business cycle, then the threshold was being inflated by system SPNs and the flagged alerts were false positives.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
- **A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.**  
  `high_confidence` · score 0.8715 · disproved by: Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack...**  
  `high_confidence` · score 0.8815 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>

## Variant

- **A Kerberos variant roasts AS-REP without preauthentication by requesting a ticket granting ticket for an account with preauthentication disabled and cracking the response offline.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A Kerberos variant forges a ticket granting ticket from the KRBTGT hash and presents the forged ticket to obtain service tickets without the password.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A Kerberos variant requests a service ticket for an SPN it does not own and uses the encrypted ticket to recover the service password offline.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.
  sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **A Kerberos variant requests service tickets for accounts with service principal names, so a Kerberos ticket for a service account can be cracked offline to recover its password.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no service ticket is issued for the SPN account or the ticket cannot be cracked, matching the baseline, showing Kerberoasting does not apply.
  sources: <https://attack.mitre.org/techniques/T1558/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
- **A Kerberos variant forges a golden ticket from the krbtgt account, so a forged Kerberos ticket grants access as any user in the realm without the user's password.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the forged ticket is rejected and only the KDC-issued baseline is accepted, showing forged tickets do not verify.
  sources: <https://attack.mitre.org/techniques/T1558/> · <https://www.rfc-editor.org/rfc/rfc4120.html>

## Chain Link

- **Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack them offline without triggering account lockout.**  
  `high_confidence` · score 0.945 · disproved by: If the domain enforces AES-only encryption with no RC4 fallback for the service tickets, or every service account has a long random password of full entropy, then the disclosed account list yields no crackable material and the chain terminates.
  sources: <https://capec.mitre.org/data/definitions/191.html> · <https://capec.mitre.org/data/definitions/497.html> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md>
- **When a write-capable principal can set msDS-AllowedToDelegateTo on a host or service account, the attacker can request a service ticket for any principal to the listed SPN and present it to that resource, so the delegated hop ends in code execution as SYSTEM on the resource server rather than as the original low-privilege identity.**  
  `high_confidence` · score 0.9175 · disproved by: A KDC that refuses the s4u TGS-REQ for a target outside the delegating account's own SPN list, or a resource service that rejects a ticket without EPA/channel binding, breaks this segment; so does a directory where no principal other than domain admins can write msDS-AllowedToDelegateTo.
  sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/> · <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained>
- **An account flagged Do not require Kerberos preauthentication can be turned into a password hash by any domain user, because the AS-REP returned in place of a pre-authentication exchange is encrypted with that user's NTLM hash.**  
  `high_confidence` · score 0.8465 · disproved by: Refuted if preauthentication is enforced for every user in the domain, or if all qualifying accounts hold passwords of high enough entropy that offline cracking fails; the roast still succeeds but yields nothing.
  sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
- **Kerberoasting is available to any domain user because the service ticket returned for a service principal name carries a portion encrypted with the service account's NTLM hash, which the attacker cracks offline without ever touching that account's password.**  
  `high_confidence` · score 0.8465 · disproved by: Refuted if every service principal name is mapped to an account whose password is a random value of high entropy, or if the domain has disabled RC4 so tickets are AES-encrypted and offline cracking is impractical.
  sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>

## False-positive rules

- **Hypothesis:** Host is Kerberoasting: one client requested TGS tickets for many SPNs in a short window
  - **Invalidated by:** the excess was entirely system SPNs, which exist in nearly every corporate environment regardless of adversary activity; the corrected unique non-system SPN count sat below threshold across a full business cycle
  - **Rule:** a Kerberoasting threshold that counts system SPNs or raw response packets is invalid; require a per-client count of unique non-system sname values before calling the fan-out an attack

- **Hypothesis:** Kerberos tickets on the network prove Kerberos relay is possible
  - **Invalidated by:** the target rejected relayed tickets and required fresh authentication, so the presence of tickets did not make relay possible
  - **Rule:** Kerberos traffic is not relayability; require a target that actually accepts relayed tickets before reporting Kerberos relay

- **Hypothesis:** A service with a SPN proves Kerberoasting will succeed
  - **Invalidated by:** the service ticket was rejected for offline cracking policy and the account used a long random password, so no usable ticket was obtained
  - **Rule:** a service principal name is not a crackable ticket; require a ticket to actually be obtained and shown crackable before reporting Kerberoasting

- **Hypothesis:** A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.
  - **Invalidated by:** Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
  - **Rule:** A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.

- **Hypothesis:** The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.
  - **Invalidated by:** Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
  - **Rule:** The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.
