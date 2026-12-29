<!-- GENERATED from db/wks.db — do not edit -->
# NTLM Authentication Weaknesses

> surface: `ad` · CWE: CWE-294 · OWASP: —
> maturity: **mature** — 78 items, 43 supported, 7 FP rules, 1 chains

An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.

**Aliases:** ntlm, ntlmv1, relay, ntlm relay, name piping, named pipe, nbns spoofing, smb relay, responder

## Prerequisite

- **LDAP signing and Extended Protection for Authentication are target-side controls that can reject a relayed NTLM exchange; a successful relay requires a target service whose signing and channel-binding policy accepts the relayed authentication.**  
  `high_confidence` · score 0.863 · disproved by: A relay can fail after the victim authenticates to the attacker because the target rejects the unsigned or channel-mismatched exchange. Do not report a relay from the capture alone; require the target-side session and confirm the target's signing and channel-binding policy.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
- **NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.**  
  `high_confidence` · score 0.8515 · disproved by: If the estate is homogeneous and every domain-joined host is Kerberos-only with NTLM disabled at the DC and on all clients, then any NTLM handshake is by definition outside the baseline and no per-host baseline work is required to call it anomalous.
  sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>

## Signal

- **A detection signal fires when anomalous LLMNR and NBT-NS traffic coincides with unauthorized SMB relay attempts, because the combination distinguishes poisoning from ordinary name resolution noise.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the same LLMNR and NBT-NS pattern occurs on baseline hosts with no relay attempt; then the pattern is ordinary noise and must not fire.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense>

## Technique

- **LLMNR, NBT-NS and mDNS poisoning forces a host that cannot resolve a name to send its username and NTLMv2 response to the poisoner, so name resolution spoofing is the capture step of NTLM relay.**  
  `high_confidence` · score 0.984 · disproved by: Wrong if the host resolves the name through DNS or a static entry and never sends authentication material to the poisoner; then poisoning captured nothing and no relay material exists.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts NTLM.**  
  `high_confidence` · score 0.9725 · disproved by: If the target service rejects the relayed exchange because message signing or channel binding is mandatory, or if no adversary-controlled authentication can be induced on the path, then NTLM relay cannot succeed and any such report is a false positive.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
- **NTLM cannot verify the server identity, so a client that authenticates to a spoofed server hands the attacker a response that can be relayed to the real server.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the client refuses to authenticate to the spoofed server or the real server requires a server-bound check the relayed response fails; then no relayable response was obtained.
  sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **Printer Bug and PetitPotam coerce a victim computer to authenticate to the attacker without user interaction, supplying the relay material on demand.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the victim service runs as a low-privilege account that does not impersonate a privileged context, or the RPC function is patched; then coercion produces no usable authentication and no relay follows.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
- **A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
- **If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when the CA has the encryption enforcement configured so that NTLM relay to the RPC enrollment interface requires signing and the relay fails or the certificate request is denied. Settle it by attempting the NTLM relay against the CA RPC service and requesting a certificate; if signing is required and the relay does not yield a certificate, the vulnerability is not exploitable.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.rapid7.com/blog/post/2021/08/03/petitpotam-novel-attack-chain-can-fully-compromise-windows-domains-running-ad-cs/>
- **Pass-the-Hash authenticates as a user using the NT hash without knowing the password, because NTLM treats the hash as the credential.**  
  `high_confidence` · score 0.779 · disproved by: NTLM is disabled in favor of Kerberos, or the NT hash cannot be extracted due to Credential Guard or LSA protection.
  sources: <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/> · <https://wizardcyber.com/learning-hub/learning-post/what-is-ntlm/>
- **NTLM relay forwards a captured authentication in real time to another service, authenticating as the victim without cracking the password.**  
  `high_confidence` · score 0.779 · disproved by: SMB signing, LDAP signing, and channel binding are enforced, or no relay path exists.
  sources: <https://amandaguglieri.github.io/hackinglife/authentication/ntlm/> · <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/>
- **: **  
  `supported` · score 0.6715
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec> · <https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/securing-privileged-access> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/Kevin-Robertson/Inveigh> · <https://github.com/fox-it/mitm6> · <https://github.com/lgandx/Responder> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/ShutdownRepo/ShadowCoerce> · <https://github.com/leechristensen/SpoolSample> · <https://github.com/p0dalirius/Coercer> · <https://github.com/topotam/PetitPotam> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/SwiftOnSecurity/sysmon-config> · <https://github.com/zeek/zeek> · <https://learn.microsoft.com/en-us/defender-for-identity/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/wh0amitz/ShadowCreds> · <https://hackerone.com/reports?querystring=LDAP%20relay> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding-token>
- **: **  
  `supported` · score 0.6165
  sources: <https://dirkjanm.io/ntlm-relay-attacks-pre-auth/> · <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5d9e3c3c-3c3c-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/channel-binding-tokens> · <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-1040> · <https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1019> · <https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1040> · <https://www.samba.org/samba/security/CVE-2021-XXXX.html>
- **: **  
  `supported` · score 0.6165
  sources: <https://dirkjanm.io/ntlm-relay-attacks-pre-auth/> · <https://github.com/fortra/impacket> · <https://github.com/topotam/PetitPotam> · <https://hackerone.com/reports?querystring=NTLM%20relay> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay>
- **: **  
  `supported` · score 0.6165
  sources: <https://dirkjanm.io/ntlm-relay-attacks-cross-protocol/> · <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/ly4k/Certipy/wiki/ESC8> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-channel-binding> · <https://www.zerodayinitiative.com/blog/2021/9/28/cve-2021-26855-exchange-server-ssrf>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-channel-binding> · <https://posts.specterops.io/certified-pre-owned-d95910965cd2>
- **: **  
  `supported` · score 0.6165
  sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec> · <https://hackerone.com/reports?querystring=SMB%20relay> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.stealthbits.com/what-is-ntlmv2/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/lgandx/Responder> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/lm-compatibility>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/lgandx/Responder> · <https://hashcat.net/wiki/doku.php?id=ntlm> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-ntlm> · <https://www.secureauth.com/blog/drop-the-mic-ntlm-relay-attack>
- **: **  
  `supported` · score 0.6165
  sources: <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5d9e3c3c-3c3c-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-enhancements> · <https://www.wireshark.org/docs/dfref/n/ntlmssp.html>
- **: **  
  `supported` · score 0.6085
  sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://hackerone.com/reports?querystring=cross-protocol%20relay> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/channel-binding-tokens>
- **: **  
  `supported` · score 0.6085
  sources: <https://hackerone.com/reports?querystring=hash%20cracking> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements> · <https://www.openwall.com/john/>
- **: **  
  `supported` · score 0.6085
  sources: <https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://hackerone.com/reports?querystring=HTTP%20NTLM%20relay> · <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/authentication/windowsauthentication/extendedprotection>

## Test

- **A name-resolution poisoning test compares authentication material captured when the poisoner answers LLMNR queries with material captured during normal DNS resolution, because only the poisoned capture proves spoofing.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the poisoned and baseline runs send authentication material to the same destination; then the poisoner did not divert the resolution and no capture is proven.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview>
- **A relay test compares a session established by relaying a captured response against a session the attacker could establish by cracking that response, because relay success without cracking is the proof of relay.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the relayed session is no stronger than the baseline with no authentication at all; then the response was not relayed into a usable session.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
- **An SMB relay test compares a relay attempt against a target whose SMB signing required bit is set with the same attempt against one where it is not, because only the unsigned target should accept the relay.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if both targets accept the relay equally, or both reject it; then signing state does not govern the outcome and the differential proves nothing about signing.
  sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **An NTLM relay test verifies relay exposure by comparing SMB signing enforcement on the target against a signing-required baseline.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a server that negotiates NTLM from one that actually permits relay without SMB signing.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **To decide this case, observe: Absent those artifacts, and absent any NTLMv2 challenge/response pair relayed onward to a second service, the correct classification is coercion attempt with unconfirmed credential exposure.**  
  `high_confidence` · score 0.879 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ntlm.fp_rule.single_outbound_smb_type3_is_unc_coercion_not_hash_theft) states the full boundary.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>

## Validation

- **An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
- **An SMB signing validation confirms the target actually requires signing, because signing enabled but not required still leaves the target relayable.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the target sets the signing required bit yet still accepts the relay probe; then the bit is decorative and the target is not signing-enforced.
  sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>

## Fp Rule

- **A captured NTLM response alone does not prove relay, because relay also requires a target that accepts the response without signing or channel binding.**  
  `high_confidence` · score 0.93 · disproved by: Wrong if the captured response was in fact accepted by a target in a relayed session; then capture plus acceptance is relay and the rule must not reject it.
  sources: <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
- **One outbound SMB session carrying an NTLM Type-3 authenticate message to an external address is the expected result of a UNC link, not evidence that NTLM hashes were stolen; hash theft requires server-side relay artifacts to be present.**  
  `high_confidence` · score 0.8715 · disproved by: The external SMB server emits the Impacket default NTLM challenge and default GUID, or the captured Type-3 response is replayed successfully to a second host or service as an authenticated session, which turns the observation from coercion into confirmed credential theft.
  sources: <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>
- **SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.**  
  `high_confidence` · score 0.808 · disproved by: A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.
  sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.**  
  `high_confidence` · score 0.8815 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ntlm.fp_rule.auto.derived) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/archive/blogs/miriamxyra/stop-using-lan-manager-and-ntlmv1> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>

## Impact

- **Relaying NTLM authentication to ADCS web enrollment can obtain a certificate for the relay victim, which the attacker can then use to impersonate that victim; ADCS is a relay target distinct from SMB and LDAP.**  
  `high_confidence` · score 0.8715 · disproved by: An ADCS web-enrollment endpoint being reachable is not proof of a relay. Reject the finding unless the CA issued a certificate for the relayed identity and that certificate authenticated to a service outside the engagement's authorized test path, or the certificate's issuance is otherwise demonstrated.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>

## Variant

- **An NTLM relay variant relays intercepted NTLMv1/v2 hashes to an SMB target, so the relayed hash authenticates as the victim without the victim's password.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the relayed hash is rejected by the SMB target and only the direct baseline authenticates, showing relay is not accepted.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **An NTLM relay variant poisons LLMNR name resolution, so a host that cannot resolve a name sends its NTLMv2 hash to the attacker's system where it can be relayed or cracked.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no NTLMv2 hash is sent to the attacker's system and the result matches the disabled baseline, showing LLMNR does not disclose hashes.
  sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
- **The ADCS ESC8 variant relays coerced authentication to web enrollment over HTTP or HTTPS without Extended Protection for Authentication, obtaining a certificate for the victim.**  
  `high_confidence` · score 0.954 · disproved by: Wrong if the enrollment endpoint enforces EPA or the victim cannot enroll a suitable certificate; then relay yields no certificate for the victim.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>

## Concept

- **NTLMv1 uses DES-based responses that can be converted back to the NT hash, making it significantly weaker than NTLMv2.**  
  `high_confidence` · score 0.7755 · disproved by: NTLMv1 is disabled via GPO (LmCompatibilityLevel 5), or only Kerberos is permitted.
  sources: <https://learn.microsoft.com/en-us/archive/blogs/miriamxyra/stop-using-lan-manager-and-ntlmv1> · <https://wizardcyber.com/learning-hub/learning-post/what-is-ntlm/>

## False-positive rules

- **Hypothesis:** NTLM authentication traffic on the network proves NTLM relay is possible
  - **Invalidated by:** the target rejected relayed authentication and required channel binding, so the presence of NTLM traffic did not make relay possible
  - **Rule:** NTLM traffic is not relayability; require a target that actually accepts relayed authentication before reporting NTLM relay

- **Hypothesis:** A server that offers NTLM proves it will accept relayed credentials
  - **Invalidated by:** the relayed authentication was rejected while the direct authentication succeeded, so the server did not accept relayed credentials
  - **Rule:** offering NTLM is not accepting relay; require a relayed authentication to succeed before claiming NTLM relay exposure

- **Hypothesis:** SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.
  - **Invalidated by:** A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.
  - **Rule:** SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.

- **Hypothesis:** LLMNR name-resolution poisoning traffic proves NTLM relay is possible
  - **Invalidated by:** the target required channel binding and rejected the relayed response while accepting direct authentication, so relay was not possible
  - **Rule:** poisoning traffic is not relayability; require the target to actually accept a relayed authentication before reporting NTLM relay
