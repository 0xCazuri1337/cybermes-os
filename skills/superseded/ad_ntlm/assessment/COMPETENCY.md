# Methodology — NTLM Authentication Weaknesses

> Derived from 43 verified items. Regenerate with `python -m wks.methodgen --class ad_ntlm --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.

**References.** CWE-294

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**LDAP signing and Extended Protection for Authentication are target-side controls that can reject a relayed NTLM exchange; a successful relay requires a target service whose signing and channel-binding policy accepts the relayed authentication.**

Before treating a relay attempt as successful, inspect the target's policy. LDAP signing requires each request to be signed, and Extended Protection for Authentication binds the NTLM exchange to the TLS channel so a relayed token from another channel is rejected. A target with either control enforced is not a viable relay destination for that path. The proof is a completed authenticated session on the target, not a captured challenge-response or a reachable listener.

- *Disproof:* A relay can fail after the victim authenticates to the attacker because the target rejects the unsigned or channel-mismatched exchange. Do not report a relay from the capture alone; require the target-side session and confirm the target's signing and channel-binding policy.
- *Evidence:* high_confidence — [microsoft.com](https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

**NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.**

NTLM is the default fallback client-server authentication protocol inside Windows networks, so every mixed or downlevel estate produces constant NTLM exchanges that have nothing to do with an adversary. The prerequisite before any NTLM-class assertion is a baseline: which hosts normally speak NTLM, to which services, from which source addresses, and with which accounts. Post-attack work that leans on Kerberos, DNS queries, share access or generic domain-infrastructure protocols is described as virtually indistinguishable from legitimate traffic, and NTLM sits in the same category because the protocol handshake itself carries no adversary marker. Only after the baseline exists does a change - a new NTLM-speaking host, a new target service, a new source for a given host - become testable rather than an artefact of estate age.

- *Disproof:* If the estate is homogeneous and every domain-joined host is Kerberos-only with NTLM disabled at the DC and on all clients, then any NTLM handshake is by definition outside the baseline and no per-host baseline work is required to call it anomalous.
- *Evidence:* high_confidence — [proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft); [securelist.com](https://securelist.com/tr/network-anomaly-detection-in-kata/120892/); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**A detection signal fires when anomalous LLMNR and NBT-NS traffic coincides with unauthorized SMB relay attempts, because the combination distinguishes poisoning from ordinary name resolution noise.**

Mechanism: detection correlates UDP 5355 and UDP 137 anomalies with registry changes re-enabling multicast resolution and with relay attempts. The signal compares the correlated pattern against ordinary LLMNR traffic from a baseline host with no relay attempt. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the same LLMNR and NBT-NS pattern occurs on baseline hosts with no relay attempt; then the pattern is ordinary noise and must not fire.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1557/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**LLMNR, NBT-NS and mDNS poisoning forces a host that cannot resolve a name to send its username and NTLMv2 response to the poisoner, so name resolution spoofing is the capture step of NTLM relay.**

Mechanism: the poisoner answers LLMNR (UDP 5355), NBT-NS (UDP 137) and mDNS (UDP 5353) queries as if it were the requested host. The hunter poisons the name, captures the relayed authentication material, and compares the captured response against a baseline resolution with no poisoner present. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the host resolves the name through DNS or a static entry and never sends authentication material to the poisoner; then poisoning captured nothing and no relay material exists.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1557/001/); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

**An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts NTLM.**

The relay primitive is that NTLM's proof is possession of a response keyed on a shared secret and a server challenge — not a property of the TLS channel the client believes it is on. A client induced to authenticate to an attacker-controlled listener produces a response for a challenge the attacker chose; that response is then presented to a victim service, which validates it because it cannot tell the request did not arrive over the intended channel. Two ways this works in practice: capture-and-relay, where the adversary sits in the authentication path; and coercion, where the adversary induces the outbound authentication. Both are independent of hash cracking. The bound on the whole class is channel binding plus mandatory signing on the target service: if every service that accepts NTLM also requires signing, the relayed response has no valid signature and the exchange fails.

- *Disproof:* If the target service rejects the relayed exchange because message signing or channel binding is mandatory, or if no adversary-controlled authentication can be induced on the path, then NTLM relay cannot succeed and any such report is a false positive.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1557/001/); [proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

**NTLM cannot verify the server identity, so a client that authenticates to a spoofed server hands the attacker a response that can be relayed to the real server.**

Mechanism: the client computes its response against the challenge it receives, without checking that the challenger is the intended server. The hunter stands up a spoofed server, collects the response, relays it to the real target, and compares the resulting session against a baseline direct authentication by the same client. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the client refuses to authenticate to the spoofed server or the real server requires a server-bound check the relayed response fails; then no relayable response was obtained.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

**Printer Bug and PetitPotam coerce a victim computer to authenticate to the attacker without user interaction, supplying the relay material on demand.**

Mechanism: the coercion primitive calls a vulnerable RPC function on the victim that makes the victim connect to an attacker-controlled path, and the connection attempt carries the victim computer account authentication. The hunter triggers the coercion, captures the authentication, and compares it against a baseline host that was never coerced. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the victim service runs as a low-privilege account that does not impersonate a privileged context, or the RPC function is patched; then coercion produces no usable authentication and no relay follows.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

**A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.**

Mechanism: once the NTLM response is captured, the relay tool encapsulates it into the target protocol and presents it to that service. The hunter relays the same captured response into LDAP, MSSQL and HTTP targets separately and compares which service accepts it against a baseline target that never received the response. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1557/001/); [raw.githubusercontent.com](https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py)

**If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing.**

ccount. 
 If CertificateMappingMethods includes the UPN bit (0x4) (located at HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel). An attacker can compromise any account, even those without a userPrincipalName, such as machine accounts, including Domain Controllers, through the proxy account controlled with GenericWrite permissions.  
 
 ESC11 - Relaying NTLM to ICPR 
 If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing. By leveraging authentication coercion, it is possible to relay any Domain Computer’s authentication request to the CA and request a certificate as that machine account. This effectively grants access to any machine within the domain and poses a risk of a full Domain compromise. 
 As seen in ESC8, an attacker can potentially gain full control of a domain by requesting a certificate for the Domain

- *Disproof:* Refuted when the CA has the encryption enforcement configured so that NTLM relay to the RPC enrollment interface requires signing and the relay fails or the certificate request is denied. Settle it by attempting the NTLM relay against the CA RPC service and requesting a certificate; if signing is required and the relay does not yield a certificate, the vulnerability is not exploitable.
- *Evidence:* high_confidence — [nccgroup.com](https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/); [rapid7.com](https://www.rapid7.com/blog/post/2021/08/03/petitpotam-novel-attack-chain-can-fully-compromise-windows-domains-running-ad-cs/)

**Pass-the-Hash authenticates as a user using the NT hash without knowing the password, because NTLM treats the hash as the credential.**

The NT hash is an unsalted MD4 hash of the password. Since NTLM uses the hash directly for authentication, an attacker who extracts it from LSASS, SAM, or NTDS.dit can authenticate anywhere NTLM is accepted. This is a core lateral movement technique in Windows networks.

- *Disproof:* NTLM is disabled in favor of Kerberos, or the NT hash cannot be extracted due to Credential Guard or LSA protection.
- *Evidence:* high_confidence — [cyberdefenders.org](https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/); [wizardcyber.com](https://wizardcyber.com/learning-hub/learning-post/what-is-ntlm/)

**NTLM relay forwards a captured authentication in real time to another service, authenticating as the victim without cracking the password.**

Because NTLM lacks mutual authentication, an attacker in the middle can relay a client's authentication to a different server. The attacker never learns the password. Relay succeeds when the target service does not enforce SMB/LDAP signing or channel binding, and the relayed account has useful privileges on the target.

- *Disproof:* SMB signing, LDAP signing, and channel binding are enforced, or no relay path exists.
- *Evidence:* high_confidence — [amandaguglieri.github.io](https://amandaguglieri.github.io/hackinglife/authentication/ntlm/); [cyberdefenders.org](https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview); [pages.nist.gov](https://pages.nist.gov/800-63-3/sp800-63b.html)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/lgandx/Responder); [hashcat.net](https://hashcat.net/wiki/doku.php?id=example_hashes); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/topotam/PetitPotam); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/SwiftOnSecurity/sysmon-config); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/topotam/PetitPotam); [hackerone.com](https://hackerone.com/reports?querystring=LDAP%20relay); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding-token)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-pre-auth/); [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-pre-auth/); [github.com](https://github.com/topotam/PetitPotam); [hackerone.com](https://hackerone.com/reports?querystring=NTLM%20relay)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-cross-protocol/); [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-channel-binding)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a); [posts.specterops.io](https://posts.specterops.io/certified-pre-owned-d95910965cd2)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-ad/); [github.com](https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py); [hackerone.com](https://hackerone.com/reports?querystring=SMB%20relay)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blog.stealthbits.com](https://blog.stealthbits.com/what-is-ntlmv2/); [github.com](https://github.com/lgandx/Responder); [hashcat.net](https://hashcat.net/wiki/doku.php?id=example_hashes)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/lgandx/Responder); [hashcat.net](https://hashcat.net/wiki/doku.php?id=ntlm); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-ntlm)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a); [wireshark.org](https://www.wireshark.org/docs/dfref/n/ntlmssp.html)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-ad/); [github.com](https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py); [hackerone.com](https://hackerone.com/reports?querystring=cross-protocol%20relay)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [hackerone.com](https://hackerone.com/reports?querystring=hash%20cracking); [hashcat.net](https://hashcat.net/wiki/doku.php?id=example_hashes); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [dirkjanm.io](https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/); [github.com](https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py); [hackerone.com](https://hackerone.com/reports?querystring=HTTP%20NTLM%20relay)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.**

Mechanism: the MIC protects all three NTLM messages and the server validates it on receipt. The validator flips a bit in the exchange and compares authentication success against an unmodified baseline exchange, treating failure of the tampered exchange as MIC validation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.
- *Evidence:* high_confidence — [blackhillsinfosec.com](https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

**An SMB signing validation confirms the target actually requires signing, because signing enabled but not required still leaves the target relayable.**

Mechanism: the validator parses the SMB negotiate response for the signing required bit and attempts a relay probe against the target. Only a target that both sets the required bit and rejects the relay probe validates as signing-enforced; the result is compared against a known unsigned baseline target. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the target sets the signing required bit yet still accepts the relay probe; then the bit is decorative and the target is not signing-enforced.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A captured NTLM response alone does not prove relay, because relay also requires a target that accepts the response without signing or channel binding.**

Mechanism: the rejection rule checks whether any target actually accepted the relayed response in a session. Only an accepted relayed session defeats the rule; a captured response with no accepting target does not. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the captured response was in fact accepted by a target in a relayed session; then capture plus acceptance is relay and the rule must not reject it.
- *Evidence:* high_confidence — [blackhillsinfosec.com](https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/)

**One outbound SMB session carrying an NTLM Type-3 authenticate message to an external address is the expected result of a UNC link, not evidence that NTLM hashes were stolen; hash theft requires server-side relay artifacts to be present.**

The observation is a single outbound SMB connect from a workstation to an external IP followed by an NTLM negotiate/challenge/authenticate exchange, which is what coercion looks like: a specially crafted malicious script can coerce the victim machine to connect back to the attack system using SMB and authenticate. Because coercion is the whole mechanism, the client-side exchange is identical whether the server harvests the response or merely receives it and drops it, and the server has no obligation to relay anything. A single Type-3 therefore proves the client was made to authenticate, not that the credential material was captured and reused. The benign reading is an Outlook message or Office document containing a UNC path. The discriminating evidence lives on the attacking server, not the client: in a real capture the server shows the open-source Impacket toolkit's default NTLM server challenge of sixteen a characters and the toolkit's default SMB GUID, and practices that are uncommon in standard SMB servers. Absent those artifacts, and absent any NTLMv2 challenge/response pair relayed onward to a second service, the correct classification is coercion attempt with unconfirmed credential exposure. Escalate only when the relay fingerprint or a second authenticated session exists.

- *Disproof:* The external SMB server emits the Impacket default NTLM challenge and default GUID, or the captured Type-3 response is replayed successfully to a second host or service as an authenticated session, which turns the observation from coercion into confirmed credential theft.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/); [proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft)

**SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.**

The victim's NTLM authentication and the attacker's SMB listener do not establish a relay. Check whether the destination SMB server requires signing for inbound sessions. If it does, the relayed authentication should fail even after the victim authenticates to the capture listener. Report the control state and the target-side session result, not the capture artifact. A signing-enabled server can still be a finding for other relay paths, so scope the claim to this target and protocol.

- *Disproof:* A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 6. Impact

_What is actually demonstrable, and what to stop claiming._

**Relaying NTLM authentication to ADCS web enrollment can obtain a certificate for the relay victim, which the attacker can then use to impersonate that victim; ADCS is a relay target distinct from SMB and LDAP.**

The attacker positions between a victim that initiates NTLM authentication and an ADCS web-enrollment endpoint, then relays the exchange so the CA issues a certificate for the victim identity. The certificate is later used for authentication as that identity. The proof is the issued certificate and a successful authentication with it, not the SMB listener alone. Scope the finding to the CA, template, and enrollment endpoint that accepted the relayed authentication.

- *Disproof:* An ADCS web-enrollment endpoint being reachable is not proof of a relay. Reject the finding unless the CA issued a certificate for the relayed identity and that certificate authenticated to a service outside the engagement's authorized test path, or the certificate's issuance is otherwise demonstrated.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/); [specterops.io](https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/)

## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Chaining.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
