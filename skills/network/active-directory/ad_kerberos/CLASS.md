<!-- GENERATED from db/wks.db — do not edit -->
# Kerberos Authentication Weaknesses

## Definition

Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.

- **CWE:** CWE-287
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["kerberoasting", "kerberoast", "asrep roasting", "as-rep roasting", "asreproasting", "golden ticket", "silver ticket", "spn", "service principal name", "ticket forgery", "tgs request", "service ticket", "krbtgt"]

Canonical home for `ad_kerberos`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A single host receiving TGS-REP responses for numerous unique SPNs inside a short window is an early observable for Kerberoasting but is identical to legitimate service-ticket traffic.**

The fan-out shape to alert on is one client name, many unique service names, one time window, all non-system service accounts. Kerberoasting produces exactly this because a single TGT holder requests TGS tickets for many SPNs in sequence. What makes it only a signal: the TGS ticket requests an attacker makes are byte-for-byte the same as ordinary legitimate requests, and every domain generates a high volume of Kerberos traffic, so there is no signature to match on. A management server, a monitoring agent, or an SAP/mail client that legitimately services many SPNs produces the same fan-out. Treat the shape as the hypothesis generator and go looking for which service accounts were in the fan-out and whether they are non-system accounts whose password age makes offline cracking plausible.

*Disproof:* If the unique SPNs in the window resolve to a single known management or monitoring principal that is documented to service that SPN set on a schedule, then the fan-out is the agent's normal behaviour and the Kerberoasting hypothesis for that host is invalidated.

**A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack...**

Derived from info_disclosure.fp_rule.auto.derived, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.

## Exploitation

**This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions.**

isn't likely to go anywhere any time soon since Microsoft is improving and blending implementations with Azure AD. Another interesting stat to consider is that just in the last two years, Microsoft has had over 2000 reported vulnerabilities tied to a CVE . AD's many services and main purpose of making information easy to find and access make it a bit of a behemoth to manage and correctly harden. This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions. Tie these misconfigurations and ease of access with common user and OS vulnerabilities, and you have a perfect storm for an attacker to take advantage of. With all of this in mind, this module will explore some of these common issues and show us how to identify, enumerate, and take advantage of their existence. We will practice enumerating AD utilizing native tools and languages such as Sysintern

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations".

**This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice.**

n compromise and looking for every possible path to Domain Admin level access within the testing period. Many open-source tools are available to facilitate enumerating and attacking Active Directory. To be most effective, we must understand how to perform as much of this enumeration manually as possible. More importantly, we need to understand the "why" behind certain flaws and misconfigurations. This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice. 
 We need to be comfortable enumerating and attacking AD from both Windows and Linux, with a limited toolset or built-in Windows tools, also known as " living off the land ." It is common to run into situations where our tools fail, are being blocked, or we are conducting an assessment where the client has us work from a managed workstation or VDI instance instead of the customized Linux or Windo

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This will make us more effective as attackers and equip us to give sound recommendations t".

**SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.**

ra and Medusa, and the importance of strong password practices. It covers various attack scenarios, such as targeting SSH, FTP, and web login forms. 
 
 
 
 SQL Injection Fundamentals 
 
 
 Medium 
 
 
 17 Sections 
 
 Reward: +10 
 
 Databases are an important part of web application infrastructure and SQL (Structured Query Language) to store, retrieve, and manipulate information stored in them. SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. 
 
 
 
 SQLMap Essentials 
 
 
 Easy 
 
 
 11 Sections 
 
 Reward: +20 
 
 The SQLMap Essentials module will teach you the basics of using SQLMap to discover various types of SQL Injection vulnerabilities, all the way to the advanced enumeration of databases to retrieve all data of interest. 
 
 
 
 Cross-Site Scripting (XSS) 
 
 
 Easy 
 
 
 10 Sections 
 
 Reward: +20 
 
 Cross-Site Scripting (

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".

**If it is a computer/service account, the attacker can forge an RC4-encrypted Kerberos silver ticket and impersonate a privileged account to the host or the service.**

ing NTLM responses for cracking. Responder is the most well-known and widely used tool, but Inveigh and Farmer deserve an honorable mention, too. 
 An attacker can potentially crack a captured NTLM exchange, whether it’s NTLMv1 or NTLMv2, to recover the password if it is not sufficiently strong . In the case of NTLMv1, the NT hash can always be recovered, and it can be abused in a couple of ways. If it is a computer/service account, the attacker can forge an RC4-encrypted Kerberos silver ticket and impersonate a privileged account to the host or the service. The NT hash can also be used for NTLM authentication, without cracking the cleartext password, through the infamous Pass the Hash attack. 
 Pass the Hash 
 When taking a closer look at the NTLMv1 and NTLMv2 flows, you may notice that, technically, we don’t need the cleartext password to produce a valid NTLM response. If we skip the first step in the flow, the NT hash is all we need. 
 
 
 Who Nee

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If it is a computer/service account, the attacker can forge an RC4-encrypted Kerberos silv".

**A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.**

Kerberos preauthentication exists so that a wrong password produces an encrypted timestamp the client cannot produce — the KDC proves the client knows the key. Disable it and the AS-REP comes back regardless of whether the supplied credential is valid, and the reply is encrypted with the account password hash. The attack is: enumerate accounts with preauthentication disabled (an ordinary domain account is enough), send an AS-REQ without the encrypted timestamp to each, collect the AS-REPs, crack them offline. Because the enumeration step is LDAP and the cracking step is local, both halves leave different traces — an LDAP query sweeping the userAccountControl bit, then a burst of offline work on the one host. Check the userAccountControl flag as a baseline control: preauthentication is on by default, so any account with it off is a deliberate exception and worth its own ticket.

*Disproof:* If enumeration returns no accounts with preauthentication disabled, or an AS-REQ without an encrypted timestamp is rejected with KDC_ERR_PREAUTH_REQUIRED for every account tested, then no AS-REP material exists and the attack has no precondition.

**A Kerberos service ticket whose SPN is issued to an account with no interactive login (a service principal) is an offline password-cracking oracle when the KDC still protects it with RC4, because the ticket's encrypted part is keyed on the account password hash.**

Kerberoasting needs no privilege at all: any domain principal can request a TGS ticket for any SPN it names, and the KDC will return one encrypted with that SPN's account key. When that key is RC4 (etype 23), the returned ciphertext is crackable offline with no further interaction with the domain — the whole attack happens locally after a single request. Test procedure: request a service ticket for a target SPN with any low-privilege domain credential, record the etype and cipher, then attempt to crack the ticket offline. A domain that has globally disabled RC4 for service tickets makes this untestable in the classic form, which is exactly the mitigation ATT&CK names. The interesting hunting signal is not the crack but the request pattern: many distinct SPNs requested by one principal in a short window is a request shape that legitimate administration does not produce.

*Disproof:* If the KDC refuses to issue service tickets to requesting users' RC4 (etype 23 is globally disabled), or every crackable ticket offline fails to recover the account password, then this class is not exploitable in this environment and the finding is a false positive.

**Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.**

In practice on HTB this shows up as: | `cat .\ilfreight_tgs.csv` | Used to view the contents of the .csv file from a Windows-based host. |
| `.\Rubeus.exe` | Used to view the options and functionality possible with the tool `Rubeus`. Performed from a Windows-based host. |
| `.\Rubeus.exe kerberoast /stats` | Used to check the kerberoast stats (`/stats`) within the target Windows domain from a Windows-based host. |
| `.\Rubeus.exe kerberoast /ldapfilter:'admincount=1' /nowrap` | Used to request/download TGS tickets for accounts with the `admin` count set to `1` then formats the output in an easy to view & crack manner (`/nowrap`) . Performed from a Windows-based host. |
| `.\Rubeus.exe kerberoast /user:testspn /nowrap` | Used to request/download a TGS ticket for a specific user (`/user:testspn`) the formats the output in an easy to view & crack manner (`/nowrap`). Performed from a Windows-based host. |

Write-up provenance: ajcriado/htb-writeups :: Academy/CPTS/Content Summary/13. Active Directory Enumeration & Attacks.md (6753 words, classified network).

*Disproof:* Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.

**Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.**

KRBTGT is a single account whose key is shared by every TGT the KDC issues, so it converts a single-credential compromise into domain-wide ticket forgery: any identity, any ticket lifetime, any group membership, forged at will. This is why rotating KRBTGT twice is the accepted containment step — one rotation does not invalidate tickets already in circulation because the previously active key still validates them. Obtain the hash via credential dumping on a domain controller, then mint a ticket for a target user. The forensic asymmetry worth hunting for: forged tickets can carry lifetimes no KDC would ever issue, because the forger picks the ticket times rather than having them negotiated. Correlating ticket lifetime against issuance time catches tickets that no legitimate AS exchange could have produced.

*Disproof:* If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.

**An AD account with a service principal name set is requestable by any authenticated domain principal, and the returned ticket is encrypted with the account's own long-term key, so the SPN inventory is the precondition that makes offline key recovery a single request away.**

What the primitive gives you: the SPN list. Tenable states that Kerberoasting is an abuse of the Kerberos protocol to harvest password hashes from Active Directory, and that if a user (service) account has an SPN set, any authenticated user can request service tickets for that account, with the returned ticket encrypted with the NTLM hash of the account's password. The precondition the next link needs is precisely this: a TGT for any domain principal, because the client must present its TGT to request the service ticket for that specific service. Observation that proves the precondition holds: a TGS-REQ for a named SPN returns STATUS_OK and a service ticket whose decryption key is the target account's long-term key. Point-in-time scanning is not enough here, since Tenable notes that point-in-time scans risk missing active threats like Kerberoasting.

*Disproof:* If the domain enforces AES-only service tickets and the SPNs are all AES with long keys, or if no low-privilege principal holds a TGT at all, the request fails or the returned ticket is not crackable with the assumed key material, and the technique has no entry point.

**In June 2022 I found an interesting issue number 2310 with the handling of RC4 encryption that allowed you to authenticate as another user if you could either interpose on the Kerberos network traffic to and from the KDC or directly if the user was configured to disable typical pre-authentication requirements.**

Thursday, October 27, 2022 

 
 
 
 
 
 
 
 
 
 RC4 Is Still Considered Harmful 
 
 
 
 
 

 By James Forshaw, Project Zero I've been spending a lot of time researching Windows authentication implementations, specifically Kerberos. In June 2022 I found an interesting issue number 2310 with the handling of RC4 encryption that allowed you to authenticate as another user if you could either interpose on the Kerberos network traffic to and from the KDC or directly if the user was configured to disable typical pre-authentication requirements. This blog post goes into more detail on how this vulnerability works and how I was able to exploit it with only a bare minimum of brute forcing required. Note, I'm not going to spend time fully explaining how Kerberos authentication works, there's plenty of resources online. For example this blog post by Steve Syfuhs who works at Microsoft is a good first start. Background Kerberos is a very old

*Disproof:* Refuted when the KDC negotiates AES instead of RC4 and rejects the downgraded encryption type, or when network capture shows the AS-REQ/REP exchange completes with AES keys only. Settle it by capturing Kerberos traffic and checking the encryption types on the TKT; if no RC4 downgrade occurs and authentication as another user fails despite interposition, the RC4 issue is not present.

**Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.**

his covers common methods while emphasizing real-world misconfigurations and flaws that we may encounter during an assessment. There are many additional "edge-case" possibilities not covered in this module. We will cover both modern and legacy Windows Server and Desktop versions that may be present in a client environment. 
 
 
 
 Kerberos Attacks 
 
 
 Hard 
 
 
 23 Sections 
 
 Reward: +100 
 
 Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network. Due to its prevalence throughout an Active Directory environment, it presents us with a significant attack surface when assessing internal networks. This module will explain how Kerberos works thoroughly and examines several scenarios to practice the most common attacks against it from multiple perspectives. 
 
 
 
 NTLM Relay Attacks 
 
 
 Hard 
 
 
 10 Sections 
 
 Reward: +100 
 
 The NTLM aut

*Disproof:* Refuted when Kerberos messages are shown not to authenticate users or provide service access, for example when the KDC does not issue TGT/TGS tickets and services do not accept Kerberos credentials. Settle it by observing a Kerberos AS-REQ/TGS-REQ exchange and the service ticket presentation; if no ticket is issued or accepted, the described behaviour does not occur.

## Variations

**A Kerberos variant roasts AS-REP without preauthentication by requesting a ticket granting ticket for an account with preauthentication disabled and cracking the response offline.**

Variant behavior: A Kerberos variant roasts AS-REP without preauthentication by requesting a ticket granting ticket for an account with preauthentication disabled and cracking the response offline. Probe the service ticket request, compare the response against a baseline request for an account without the target service principal name, and verify the ticket outcome before relying on it. Record the ticket request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos variant forges a ticket granting ticket from the KRBTGT hash and presents the forged ticket to obtain service tickets without the password.**

Variant behavior: A Kerberos variant forges a ticket granting ticket from the KRBTGT hash and presents the forged ticket to obtain service tickets without the password. Probe the service ticket request, compare the response against a baseline request for an account without the target service principal name, and verify the ticket outcome before relying on it. Record the ticket request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos variant requests a service ticket for an SPN it does not own and uses the encrypted ticket to recover the service password offline.**

Variant behavior: A Kerberos variant requests a service ticket for an SPN it does not own and uses the encrypted ticket to recover the service password offline. Probe the service ticket request, compare the response against a baseline request for an account without the target service principal name, and verify the ticket outcome before relying on it. Record the ticket request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos variant requests service tickets for accounts with service principal names, so a Kerberos ticket for a service account can be cracked offline to recover its password.**

The sub-form is Kerberoasting: adversaries may abuse Kerberos by stealing tickets or forging tickets to enable unauthorized access, and service ticket requests for SPN accounts are the Kerberoasting path. The probe requests a service ticket for a low-privilege SPN account and compares whether the ticket is issued with a baseline account without an SPN, verifying the variant when a crackable service ticket is returned. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no service ticket is issued for the SPN account or the ticket cannot be cracked, matching the baseline, showing Kerberoasting does not apply.

**A Kerberos variant forges a golden ticket from the krbtgt account, so a forged Kerberos ticket grants access as any user in the realm without the user's password.**

The sub-form is golden-ticket forgery: Kerberos has three participants, client, service and Key Distribution Center, and clients are granted access through Kerberos tickets originating from the KDC, so a ticket forged with the krbtgt key is accepted as KDC-issued. The probe presents a forged ticket and compares the access granted with a legitimately issued ticket baseline, verifying the variant when the forged ticket is accepted as the claimed identity. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the forged ticket is rejected and only the KDC-issued baseline is accepted, showing forged tickets do not verify.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.ad_kerberos.auto.01` — ad_kerberos: observe, exercise, confirm (goal: `Establish, exercise and confirm a ad_kerberos condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.**

The lookalike is a domain where the unique-SPN count crosses the alerting threshold even though no roasting occurred. The cause is arithmetic, not adversary behaviour: every domain carries a large fixed set of system SPNs on KRBTGT and the replication pseudo-accounts, and those SPNs are present whether or not anyone attacks. Counting them inflates every client's total and pushes legitimate hosts over the line. Detection logic must exclude system SPNs before applying the threshold, and it must count only unique sname values per client rather than raw response counts, because a raw count cannot distinguish one client fanning out over many services from many clients each asking for one service. Anything built on a raw TGS-REP counter will generate high-volume false positives in a normal estate.

*Disproof:* If a per-client unique-SPN count computed with system SPNs excluded stays below threshold across the estate's normal traffic for a full business cycle, then the threshold was being inflated by system SPNs and the flagged alerts were false positives.

**A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.**

Discard the finding when the only observation is one 4769 record, or when the ticket was requested with AES encryption by a machine account, because the source states a service ticket request is legitimate activity and none of its indicators are malicious by itself. It survives when 4769 shows encryption type 0x17 requested by a user account for many different services in a short window.

*Disproof:* Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.

**The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.**

Discard when the report counts SPNs and requests tickets but shows no recovered secret: a ticket is only encrypted with the account hash, so a 25-character or gMSA-managed password makes the roasting step ineffective and the artefact is configuration, not compromise. It survives when an actual ticket was extracted and either cracked to cleartext or replayed successfully.

*Disproof:* Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
**Hypothesis:** A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.
- Invalidated by: Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
- **Rejection rule:** A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.

**Hypothesis:** The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.
- Invalidated by: Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
- **Rejection rule:** The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.

**Hypothesis:** Host is Kerberoasting: one client requested TGS tickets for many SPNs in a short window
- Invalidated by: the excess was entirely system SPNs, which exist in nearly every corporate environment regardless of adversary activity; the corrected unique non-system SPN count sat below threshold across a full business cycle
- **Rejection rule:** a Kerberoasting threshold that counts system SPNs or raw response packets is invalid; require a per-client count of unique non-system sname values before calling the fan-out an attack

**Hypothesis:** Kerberos tickets on the network prove Kerberos relay is possible
- Invalidated by: the target rejected relayed tickets and required fresh authentication, so the presence of tickets did not make relay possible
- **Rejection rule:** Kerberos traffic is not relayability; require a target that actually accepts relayed tickets before reporting Kerberos relay

**Hypothesis:** A service with a SPN proves Kerberoasting will succeed
- Invalidated by: the service ticket was rejected for offline cracking policy and the account used a long random password, so no usable ticket was obtained
- **Rejection rule:** a service principal name is not a crackable ticket; require a ticket to actually be obtained and shown crackable before reporting Kerberoasting

## Validation

**AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.**

Send an AS-REQ for the target account and check whether the KDC returns an AS-REP without requiring preauthentication. When preauthentication is disabled, the returned data is encrypted with a key derived from the user's password, so it can be cracked offline without first authenticating to the domain. Record the account, the preauthentication flag, the encryption type, and the cracking result. A normal preauthenticated AS-REQ is not evidence for this path.

*Disproof:* If the account requires preauthentication, the KDC does not return a crackable AS-REP blob, so a failed AS-REQ is not evidence. An AS-REP is not a cracked password until the key is recovered.

**A Kerberos test verifies SPN registration on a service account by comparing a service ticket request against a baseline service that was never registered.**

Probe procedure: SPN registration and ticket issuance Request a service ticket for a target SPN and compare the response with a baseline request for an account that has no ticket to request. Verify the encryption type and response fields from the probe output before concluding. A differential result between the target and the baseline separates a real Kerberos ticket misconfiguration from a legitimate service ticket request. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same SPN registration on the sign-in account and ticket composition and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos test verifies SPN host uniqueness by comparing service ticket responses across running instances against a baseline of a single registered instance.**

Probe procedure: SPN registration for each running instance Request a service ticket for a target SPN and compare the response with a baseline request for an account that has no ticket to request. Verify the encryption type and response fields from the probe output before concluding. A differential result between the target and the baseline separates a real Kerberos ticket misconfiguration from a legitimate service ticket request. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same service principal name uniqueness per host and per instance and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos test verifies offline cracking of an encrypted TGS ticket by comparing a cracked service ticket against a baseline ticket issued for a strong password account.**

Probe procedure: encrypted TGS ticket content Request a service ticket for a target SPN and compare the response with a baseline request for an account that has no ticket to request. Verify the encryption type and response fields from the probe output before concluding. A differential result between the target and the baseline separates a real Kerberos ticket misconfiguration from a legitimate service ticket request. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same encryption of the service ticket with the service password hash and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos test verifies a TGS service ticket request for an SPN by comparing the ticket response against a baseline account with no service principal name.**

Probe procedure: the TGS request returns a ticket for the target SPN Request a service ticket for a target SPN and compare the response with a baseline request for an account that has no ticket to request. Verify the encryption type and response fields from the probe output before concluding. A differential result between the target and the baseline separates a real Kerberos ticket misconfiguration from a legitimate service ticket request. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same TGS ticket issuance depends on SPN registration and ticket caching and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.

**A Kerberos test verifies ticket cache reuse by comparing a service ticket request made with a cached ticket granting ticket against a baseline without the ticket.**

Probe procedure: ticket cache contents and ticket reuse Request a service ticket for a target SPN and compare the response with a baseline request for an account that has no ticket to request. Verify the encryption type and response fields from the probe output before concluding. A differential result between the target and the baseline separates a real Kerberos ticket misconfiguration from a legitimate service ticket request. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same ticket granting ticket caching and ticket expiry behavior and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.

**Kerberoasting requires an authenticated domain account to request a service ticket and a target service account with a registered SPN; the returned ticket is encrypted with the service account's key and can be cracked offline.**

Request a service ticket for a target SPN using an ordinary domain account, then inspect the ticket's encryption type and the target account's SPN. The attack succeeds only when the service account has an SPN and the ticket is encrypted with a key derived from that account's password. A ticket request against an account with no SPN does not produce the crackable service ticket. Record the requester, target SPN, encryption type, and the cracking result; a ticket alone is not a recovered password.

*Disproof:* If the target account has no SPN, or the ticket uses an encryption type that is not crackable within the engagement's budget, the request is not evidence of a recoverable credential. A service ticket is not a cracked password until the key is recovered.

**A Kerberos test verifies kerberoasting by comparing a TGS service ticket response for an SPN against a baseline SPN with no service account.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe SPN enumeration and compare the Kerberos TGS response for a service account with an SPN against a baseline account with no SPN, which must return no ticket. Verify kerberoasting only when the service ticket is returned and can be replayed in a second request. Record the ticket request response.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates SPN enumeration from an actually crackable Kerberos service ticket.

**AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.**

Send an AS-REQ for the target account and check whether the KDC returns an AS-REP without requiring preauthentication. When preauthentication is disabled, the returned data is encrypted with a key derived from the user's password, so it can be cracked offline without first authenticating to the domain. Record the account, the preauthentication flag, the encryption type, and the cracking result. A normal preauthenticated AS-REQ is not evidence for this path.

*Disproof:* If the account requires preauthentication, the KDC does not return a crackable AS-REP blob, so a failed AS-REQ is not evidence. An AS-REP is not a cracked password until the key is recovered.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1558/>
  - <https://attack.mitre.org/techniques/T1558/001/>
  - <https://attack.mitre.org/techniques/T1558/003/>
  - <https://attack.mitre.org/techniques/T1558/004/>
- **capec.mitre.org** (taxonomy)
  - <https://capec.mitre.org/data/definitions/118.html>
  - <https://capec.mitre.org/data/definitions/191.html>
  - <https://capec.mitre.org/data/definitions/497.html>
- **checkmarx.com** (writeup)
  - <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
- **googleprojectzero.blogspot.com** (research)
  - <https://googleprojectzero.blogspot.com/2022/10/>
- **hackertarget.com** (blog)
  - <https://hackertarget.com/ssh-examples-tunnels/>
- **ired.team** (writeup)
  - <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat>
  - <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat.md>
  - <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing>
  - <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
  - <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
  - <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
- **microsoft.com** (research)
  - <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
  - <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
- **raw.githubusercontent.com** (writeup)
  - <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc4120.html>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
  - <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **specterops.io** (research)
  - <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **tenable.com** (research)
  - <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained>
  - <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
- **zscaler.com** (writeup)
  - <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
