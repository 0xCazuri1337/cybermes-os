# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 78 (supported 27), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 20:45 — 20 diff lines
- items: 78 (supported 32), FP rules 7, chains 1, state mature

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 78 items, 27 supported, 7 FP rules, 1 chains
+> evidence: 78 items, 32 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
@@ -40,6 +40,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 5 duplicate row(s))_
+  - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5d9e3c3c-3c3c-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level>
 - A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.
   - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
```

## 2026-12-05 21:40 — 158 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,135 +15,34 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 78 items, 32 supported, 7 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
 
 **Also called:** ntlm, ntlmv1, relay, ntlm relay, name piping, named pipe, nbns spoofing, smb relay, responder
 
 
-## Prerequisites (do not start without these)
-
-- LDAP signing and Extended Protection for Authentication are target-side controls that can reject a relayed NTLM exchange; a successful relay requires a target service whose signing and channel-binding policy accepts the relayed authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A relay can fail after the victim authenticates to the attacker because the target rejects the unsigned or channel-mismatched exchange. Do not report a relay from the capture alone; require the target-side session and confirm the target's signing and channel-binding policy.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
-- NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the estate is homogeneous and every domain-joined host is Kerberos-only with NTLM disabled at the DC and on all clients, then any NTLM handshake is by definition outside the baseline and no per-host baseline work is required to call it anomalous.
-  - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
-
-## Recon signals (where to look)
-
-- A detection signal fires when anomalous LLMNR and NBT-NS traffic coincides with unauthorized SMB relay attempts, because the combination distinguishes poisoning from ordinary name resolution noise.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the same LLMNR and NBT-NS pattern occurs on baseline hosts with no relay attempt; then the pattern is ordinary noise and must not fire.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense>
-
 ## Techniques (what to change)
 
-- :  _(merged 5 duplicate row(s))_
-  - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5d9e3c3c-3c3c-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level>
-- A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
-- An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts NTLM.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the target service rejects the relayed exchange because message signing or channel binding is mandatory, or if no adversary-controlled authentication can be induced on the path, then NTLM relay cannot succeed and any such report is a false positive.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
-- If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the CA has the encryption enforcement configured so that NTLM relay to the RPC enrollment interface requires signing and the relay fails or the certificate request is denied. Settle it by attempting the NTLM relay against the CA RPC service and requesting a certificate; if signing is required and the relay does not yield a certificate, the vulnerability is not exploitable.
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.rapid7.com/blog/post/2021/08/03/petitpotam-novel-attack-chain-can-fully-compromise-windows-domains-running-ad-cs/>
-- LLMNR, NBT-NS and mDNS poisoning forces a host that cannot resolve a name to send its username and NTLMv2 response to the poisoner, so name resolution spoofing is the capture step of NTLM relay.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the host resolves the name through DNS or a static entry and never sends authentication material to the poisoner; then poisoning captured nothing and no relay material exists.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
-- NTLM cannot verify the server identity, so a client that authenticates to a spoofed server hands the attacker a response that can be relayed to the real server.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the client refuses to authenticate to the spoofed server or the real server requires a server-bound check the relayed response fails; then no relayable response was obtained.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
-- NTLM relay forwards a captured authentication in real time to another service, authenticating as the victim without cracking the password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** SMB signing, LDAP signing, and channel binding are enforced, or no relay path exists.
-  - Sources: <https://amandaguglieri.github.io/hackinglife/authentication/ntlm/> · <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/>
-- Pass-the-Hash authenticates as a user using the NT hash without knowing the password, because NTLM treats the hash as the credential.  _(merged 1 duplicate row(s))_
-  - **Disproof:** NTLM is disabled in favor of Kerberos, or the NT hash cannot be extracted due to Credential Guard or LSA protection.
-  - Sources: <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/> · <https://wizardcyber.com/learning-hub/learning-post/what-is-ntlm/>
-- Printer Bug and PetitPotam coerce a victim computer to authenticate to the attacker without user interaction, supplying the relay material on demand.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the victim service runs as a low-privilege account that does not impersonate a privileged context, or the RPC function is patched; then coercion produces no usable authentication and no relay follows.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
-
-## Tests
-
-- A name-resolution poisoning test compares authentication material captured when the poisoner answers LLMNR queries with material captured during normal DNS resolution, because only the poisoned capture proves spoofing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the poisoned and baseline runs send authentication material to the same destination; then the poisoner did not divert the resolution and no capture is proven.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview>
-- A relay test compares a session established by relaying a captured response against a session the attacker could establish by cracking that response, because relay success without cracking is the proof of relay.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the relayed session is no stronger than the baseline with no authentication at all; then the response was not relayed into a usable session.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
-- An NTLM relay test verifies relay exposure by comparing SMB signing enforcement on the target against a signing-required baseline.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a server that negotiates NTLM from one that actually permits relay without SMB signing.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-- An SMB relay test compares a relay attempt against a target whose SMB signing required bit is set with the same attempt against one where it is not, because only the unsigned target should accept the relay.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if both targets accept the relay equally, or both reject it; then signing state does not govern the outcome and the differential proves nothing about signing.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
-- To decide this case, observe: Absent those artifacts, and absent any NTLMv2 challenge/response pair relayed onward to a second service, the correct classification is coercion attempt with unconfirmed credential exposure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ntlm.fp_rule.single_outbound_smb_type3_is_unc_coercion_not_hash_theft) states the full boundary.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>
-
-## Validation bar (how to prove it)
-
-- An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- An SMB signing validation confirms the target actually requires signing, because signing enabled but not required still leaves the target relayable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the target sets the signing required bit yet still accepts the relay probe; then the bit is decorative and the target is not signing-enforced.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
-
-## False-positive rules (when to reject it)
-
-- A captured NTLM response alone does not prove relay, because relay also requires a target that accepts the response without signing or channel binding.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the captured response was in fact accepted by a target in a relayed session; then capture plus acceptance is relay and the rule must not reject it.
-  - Sources: <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- One outbound SMB session carrying an NTLM Type-3 authenticate message to an external address is the expected result of a UNC link, not evidence that NTLM hashes were stolen; hash theft requires server-side relay artifacts to be present.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The external SMB server emits the Impacket default NTLM challenge and default GUID, or the captured Type-3 response is replayed successfully to a second host or service as an authenticated session, which turns the observation from coercion into confirmed credential theft.
-  - Sources: <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>
-- SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ntlm.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/archive/blogs/miriamxyra/stop-using-lan-manager-and-ntlmv1>
-
-## Impact framing
-
-- Relaying NTLM authentication to ADCS web enrollment can obtain a certificate for the relay victim, which the attacker can then use to impersonate that victim; ADCS is a relay target distinct from SMB and LDAP.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An ADCS web-enrollment endpoint being reachable is not proof of a relay. Reject the finding unless the CA issued a certificate for the relayed identity and that certificate authenticated to a service outside the engagement's authorized test path, or the certificate's issuance is otherwise demonstrated.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
-
-## Variants
-
-- An NTLM relay variant poisons LLMNR name resolution, so a host that cannot resolve a name sends its NTLMv2 hash to the attacker's system where it can be relayed or cracked.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no NTLMv2 hash is sent to the attacker's system and the result matches the disabled baseline, showing LLMNR does not disclose hashes.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- An NTLM relay variant relays intercepted NTLMv1/v2 hashes to an SMB target, so the relayed hash authenticates as the victim without the victim's password.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the relayed hash is rejected by the SMB target and only the direct baseline authenticates, showing relay is not accepted.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- The ADCS ESC8 variant relays coerced authentication to web enrollment over HTTP or HTTPS without Extended Protection for Authentication, obtaining a certificate for the victim.  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-12-06 00:36 — 69 diff lines
- items: 18 (supported 17), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 18 items, 17 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
 
@@ -25,15 +25,42 @@
 
 ## Techniques (what to change)
 
+- Authentication coercion (PetitPotam, PrinterBug, ShadowCoerce, Coercer) forces targets to authenticate to attacker  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://github.com/ShutdownRepo/ShadowCoerce> · <https://github.com/leechristensen/SpoolSample> · <https://github.com/p0dalirius/Coercer>
+- Comprehensive NTLM hardening: disable NTLM, enable EPA/signing, network segmentation, monitoring  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec>
+- Cross-protocol NTLM relay (HTTP->SMB, SMB->LDAP, LDAP->HTTP) bypasses protocol-specific defenses  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://hackerone.com/reports?querystring=cross-protocol%20relay>
+- Detecting NTLM relay and coercion via Windows Event Logs, network traffic, and EDR telemetry  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://github.com/SwiftOnSecurity/sysmon-config> · <https://github.com/zeek/zeek> · <https://learn.microsoft.com/en-us/defender-for-identity/>
+- Forcing NTLMv1 or LM authentication enables offline cracking due to weak cryptography  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://blog.stealthbits.com/what-is-ntlmv2/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/lgandx/Responder>
 - NTLM Channel Binding Token (CBT) MITM: TLS channel bindings not validated allowing credential relay  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Enable EPA 
   - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/exchange/security/extended-protection?view=exchserver-2019> · <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/authentication/windowsauthentication/extendedprotection>
 - NTLM MIC bypass via reflection attack: reflect challenge back to client to compute valid MIC  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Channel Binding Tokens 
   - Sources: <https://davenport.sourceforge.net/ntlm.html> · <https://en.wikipedia.org/wiki/Reflection_attack> · <https://github.com/SecureAuthCorp/impacket/blob/master/impacket/ntlm.py>
+- NTLM Message Integrity Check (MIC) bypass enables relay against patched systems  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://dirkjanm.io/ntlm-relay-attacks-pre-auth/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/channel-binding-tokens>
 - NTLM cross-protocol relay: SMB to HTTP/HTTPS relay for web application access  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Disable NTLM on web apps 
   - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fox-it/mitm6> · <https://learn.microsoft.com/en-us/exchange/security/extended-protection?view=exchserver-2019>
+- NTLM relay attacks capture authentication and forward to target systems for lateral movement  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://dirkjanm.io/ntlm-relay-attacks-pre-auth/> · <https://github.com/fortra/impacket> · <https://github.com/topotam/PetitPotam>
+- NTLM relay to HTTP/HTTPS endpoints enables web application compromise and API access  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://hackerone.com/reports?querystring=HTTP%20NTLM%20relay>
+- NTLM relay to LDAP enables domain enumeration, object modification, and privilege escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/wh0amitz/ShadowCreds>
 - NTLMv1 downgrade persistence: legacy clients/servers force NTLMv1 enabling pass-the-hash  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Disable NTLMv1 via Group Policy 
   - Sources: <https://github.com/lgandx/Responder> · <https://github.com/preempt/ntlm-info> · <https://hashcat.net/wiki/doku.php?id=example_hashes>
@@ -43,6 +70,12 @@
 - Net-NTLM hash extraction from LSASS: dump authentication hashes for offline cracking/relay  _(merged 1 duplicate row(s))_
   - **Disproof:** Prevention measures implemented: Credential Guard 
   - Sources: <https://davenport.sourceforge.net/ntlm.html> · <https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa> · <https://github.com/skelsec/pypykatz>
+- NetNTLM hashes captured via LLMNR/NBT-NS poisoning, DHCPv6, or coercion can be cracked offline or relayed  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://github.com/Kevin-Robertson/Inveigh> · <https://github.com/fox-it/mitm6> · <https://github.com/lgandx/Responder>
+- SMB signing bypass via NTLM relay enables file share access and code execution  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec>
 
 
 ## Hunt procedure
```

## 2026-12-06 03:31 — 21 diff lines
- items: 18 (supported 18), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 18 items, 17 supported, 0 FP rules, 0 chains
+> evidence: 18 items, 18 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
@@ -73,6 +73,9 @@
 - NetNTLM hashes captured via LLMNR/NBT-NS poisoning, DHCPv6, or coercion can be cracked offline or relayed  _(merged 1 duplicate row(s))_
   - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
   - Sources: <https://github.com/Kevin-Robertson/Inveigh> · <https://github.com/fox-it/mitm6> · <https://github.com/lgandx/Responder>
+- Offline NetNTLMv2 cracking with hashcat/John enables credential recovery for lateral movement  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
+  - Sources: <https://hackerone.com/reports?querystring=hash%20cracking> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements>
 - SMB signing bypass via NTLM relay enables file share access and code execution  _(merged 1 duplicate row(s))_
   - **Disproof:** NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
   - Sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec>
```
