# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 78 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 138 diff lines
- items: 78 (supported 32), FP rules 7, chains 1, state mature

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,13 +15,133 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 78 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 78 items, 32 supported, 7 FP rules, 1 chains
+> maturity: **mature**
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
 
 **Also called:** ntlm, ntlmv1, relay, ntlm relay, name piping, named pipe, nbns spoofing, smb relay, responder
 
+
+## Prerequisites (do not start without these)
+
+- Computer account coercion primitives can be triggered by Authenticated Users, so any authenticated low-privilege account is a prerequisite-satisfying coercer for relay.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if coercion succeeds only from a privileged account or fails from Authenticated Users; then low privilege does not satisfy the prerequisite.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
+- LDAP signing and Extended Protection for Authentication are target-side controls that can reject a relayed NTLM exchange; a successful relay requires a target service whose signing and channel-binding policy accepts the relayed authentication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A relay can fail after the victim authenticates to the attacker because the target rejects the unsigned or channel-mismatched exchange. Do not report a relay from the capture alone; require the target-side session and confirm the target's signing and channel-binding policy.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
+- NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the estate is homogeneous and every domain-joined host is Kerberos-only with NTLM disabled at the DC and on all clients, then any NTLM handshake is by definition outside the baseline and no per-host baseline work is required to call it anomalous.
+  - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
+
+## Recon signals (where to look)
+
+- A detection signal fires when anomalous LLMNR and NBT-NS traffic coincides with unauthorized SMB relay attempts, because the combination distinguishes poisoning from ordinary name resolution noise.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the same LLMNR and NBT-NS pattern occurs on baseline hosts with no relay attempt; then the pattern is ordinary noise and must not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense>
+
+## Techniques (what to change)
+
+- A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
+- An NTLM authentication exchange can be relayed rather than cracked: because NTLM authenticates the connection and not the channel to it, a captured challenge-response from one service is replayable against a second service that accepts NTLM.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the target service rejects the relayed exchange because message signing or channel binding is mandatory, or if no adversary-controlled authentication can be induced on the path, then NTLM relay cannot succeed and any such report is a false positive.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
+- If the CA server is not configured with the IF_ENFORCEENCRYPTICERTREQUEST attribute, an attacker can exploit this vulnerability to conduct NTLM relay attacks against the RPC service without requiring signing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the CA has the encryption enforcement configured so that NTLM relay to the RPC enrollment interface requires signing and the relay fails or the certificate request is denied. Settle it by attempting the NTLM relay against the CA RPC service and requesting a certificate; if signing is required and the relay does not yield a certificate, the vulnerability is not exploitable.
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.rapid7.com/blog/post/2021/08/03/petitpotam-novel-attack-chain-can-fully-compromise-windows-domains-running-ad-cs/>
+- LLMNR, NBT-NS and mDNS poisoning forces a host that cannot resolve a name to send its username and NTLMv2 response to the poisoner, so name resolution spoofing is the capture step of NTLM relay.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the host resolves the name through DNS or a static entry and never sends authentication material to the poisoner; then poisoning captured nothing and no relay material exists.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
+- NTLM cannot verify the server identity, so a client that authenticates to a spoofed server hands the attacker a response that can be relayed to the real server.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the client refuses to authenticate to the spoofed server or the real server requires a server-bound check the relayed response fails; then no relayable response was obtained.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
+- NTLM relay forwards a captured authentication in real time to another service, authenticating as the victim without cracking the password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** SMB signing, LDAP signing, and channel binding are enforced, or no relay path exists.
+  - Sources: <https://amandaguglieri.github.io/hackinglife/authentication/ntlm/> · <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/>
+- Pass-the-Hash authenticates as a user using the NT hash without knowing the password, because NTLM treats the hash as the credential.  _(merged 1 duplicate row(s))_
+  - **Disproof:** NTLM is disabled in favor of Kerberos, or the NT hash cannot be extracted due to Credential Guard or LSA protection.
+  - Sources: <https://cyberdefenders.org/cybersecurity-glossary/active-directory-security/> · <https://wizardcyber.com/learning-hub/learning-post/what-is-ntlm/>
+- Printer Bug and PetitPotam coerce a victim computer to authenticate to the attacker without user interaction, supplying the relay material on demand.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the victim service runs as a low-privilege account that does not impersonate a privileged context, or the RPC function is patched; then coercion produces no usable authentication and no relay follows.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
+
+## Tests
+
+- A name-resolution poisoning test compares authentication material captured when the poisoner answers LLMNR queries with material captured during normal DNS resolution, because only the poisoned capture proves spoofing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the poisoned and baseline runs send authentication material to the same destination; then the poisoner did not divert the resolution and no capture is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview>
+- A relay is not proven by the attacker's SMB listener alone: the Impacket challenge and GUID identify the capture point, while a completed relay also requires a target that accepts the relayed credentials without signing or channel binding; the LDAP/RBCD path, for example, requires unsigned LDAP.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The relay claim fails when the capture host shows only the default Impacket challenge/GUID and no second authenticated session, or when the intended target enforces SMB signing, LDAP signing, or EPA and rejects the relayed credentials.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
+- A relay test compares a session established by relaying a captured response against a session the attacker could establish by cracking that response, because relay success without cracking is the proof of relay.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the relayed session is no stronger than the baseline with no authentication at all; then the response was not relayed into a usable session.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
+- An NTLM relay test verifies relay exposure by comparing SMB signing enforcement on the target against a signing-required baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a server that negotiates NTLM from one that actually permits relay without SMB signing.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+- An SMB relay test compares a relay attempt against a target whose SMB signing required bit is set with the same attempt against one where it is not, because only the unsigned target should accept the relay.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both targets accept the relay equally, or both reject it; then signing state does not govern the outcome and the differential proves nothing about signing.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
+- To decide this case, observe: Absent those artifacts, and absent any NTLMv2 challenge/response pair relayed onward to a second service, the correct classification is coercion attempt with unconfirmed credential exposure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ntlm.fp_rule.single_outbound_smb_type3_is_unc_coercion_not_hash_theft) states the full boundary.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>
+
+## Validation bar (how to prove it)
+
+- An LDAP relay validation checks that both LDAP signing and LDAP channel binding are enforced, because either control alone can be bypassed by relay variants that drop the other.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the validator finds only one of the two enforced yet the relay probe still fails for both; then the single control, not the pair, governs and the pair-validation premise is wrong.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
+- An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- An SMB signing validation confirms the target actually requires signing, because signing enabled but not required still leaves the target relayable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the target sets the signing required bit yet still accepts the relay probe; then the bit is decorative and the target is not signing-enforced.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
+
+## False-positive rules (when to reject it)
+
+- A captured NTLM response alone does not prove relay, because relay also requires a target that accepts the response without signing or channel binding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the captured response was in fact accepted by a target in a relayed session; then capture plus acceptance is relay and the rule must not reject it.
+  - Sources: <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- One outbound SMB session carrying an NTLM Type-3 authenticate message to an external address is the expected result of a UNC link, not evidence that NTLM hashes were stolen; hash theft requires server-side relay artifacts to be present.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The external SMB server emits the Impacket default NTLM challenge and default GUID, or the captured Type-3 response is replayed successfully to a second host or service as an authenticated session, which turns the observation from coercion into confirmed credential theft.
+  - Sources: <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/10/21/cisa-warns-of-windows-smb-flaw-under-active-exploitation-cve-2025-33073/>
+- SMB signing is a target-side control: a successful SMB relay requires a server that does not require signing, while a signing requirement causes the relayed session to fail rather than proving the victim was compromised.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A signing-enabled SMB server is a blocked relay target for that path, not proof that a relay succeeded. Do not downgrade the finding to informational without checking the other target protocols, and do not report success from the victim's authentication alone.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: NTLM authentication traffic cannot be treated as an anomaly until a per-host baseline of legitimate NTLM authentication has been established for that host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ntlm.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/archive/blogs/miriamxyra/stop-using-lan-manager-and-ntlmv1>
+
+## Impact framing
+
+- Relaying NTLM authentication to ADCS web enrollment can obtain a certificate for the relay victim, which the attacker can then use to impersonate that victim; ADCS is a relay target distinct from SMB and LDAP.  _(merged 1 duplicate row(s))_
+  - **Disproof:** An ADCS web-enrollment endpoint being reachable is not proof of a relay. Reject the finding unless the CA issued a certificate for the relayed identity and that certificate authenticated to a service outside the engagement's authorized test path, or the certificate's issuance is otherwise demonstrated.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
+
+## Variants
+
... (truncated)
```

## 2026-12-05 18:57 — 54 diff lines
- items: 78 (supported 27), FP rules 7, chains 1, state mature

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 78 items, 32 supported, 7 FP rules, 1 chains
+> evidence: 78 items, 27 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
@@ -25,9 +25,6 @@
 
 ## Prerequisites (do not start without these)
 
-- Computer account coercion primitives can be triggered by Authenticated Users, so any authenticated low-privilege account is a prerequisite-satisfying coercer for relay.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if coercion succeeds only from a privileged account or fails from Authenticated Users; then low privilege does not satisfy the prerequisite.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
 - LDAP signing and Extended Protection for Authentication are target-side controls that can reject a relayed NTLM exchange; a successful relay requires a target service whose signing and channel-binding policy accepts the relayed authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** A relay can fail after the victim authenticates to the attacker because the target rejects the unsigned or channel-mismatched exchange. Do not report a relay from the capture alone; require the target-side session and confirm the target's signing and channel-binding policy.
   - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
@@ -73,9 +70,6 @@
 - A name-resolution poisoning test compares authentication material captured when the poisoner answers LLMNR queries with material captured during normal DNS resolution, because only the poisoned capture proves spoofing.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the poisoned and baseline runs send authentication material to the same destination; then the poisoner did not divert the resolution and no capture is proven.
   - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview>
-- A relay is not proven by the attacker's SMB listener alone: the Impacket challenge and GUID identify the capture point, while a completed relay also requires a target that accepts the relayed credentials without signing or channel binding; the LDAP/RBCD path, for example, requires unsigned LDAP.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The relay claim fails when the capture host shows only the default Impacket challenge/GUID and no second authenticated session, or when the intended target enforces SMB signing, LDAP signing, or EPA and rejects the relayed credentials.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/> · <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft>
 - A relay test compares a session established by relaying a captured response against a session the attacker could establish by cracking that response, because relay success without cracking is the proof of relay.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the relayed session is no stronger than the baseline with no authentication at all; then the response was not relayed into a usable session.
   - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
@@ -91,9 +85,6 @@
 
 ## Validation bar (how to prove it)
 
-- An LDAP relay validation checks that both LDAP signing and LDAP channel binding are enforced, because either control alone can be bypassed by relay variants that drop the other.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the validator finds only one of the two enforced yet the relay probe still fails for both; then the single control, not the pair, governs and the pair-validation premise is wrong.
-  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
 - An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.
   - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
@@ -136,12 +127,6 @@
 - The ADCS ESC8 variant relays coerced authentication to web enrollment over HTTP or HTTPS without Extended Protection for Authentication, obtaining a certificate for the victim.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the enrollment endpoint enforces EPA or the victim cannot enroll a suitable certificate; then relay yields no certificate for the victim.
   - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
-- The SOCKS relay variant treats a relayed connection as a proxy for follow-on tooling, so a single captured authentication gives the attacker a chained network path.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the SOCKS proxy carries no usable relayed session or the follow-on tool fails through it; then the variant adds no chained path.
-  - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
-- The drop-the-MIC variant relays an SMB connection to LDAPS by removing the integrity check, turning an SMB capture into a domain controller session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the domain controller still rejects the MIC-less relay or the CVE is patched; then the variant reaches no LDAPS session.
-  - Sources: <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 
 ## Rejected before you report
 
```

## 2026-12-05 21:04 — 20 diff lines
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

## 2026-12-06 02:15 — 22 diff lines
- items: 78 (supported 43), FP rules 7, chains 1, state mature

```diff
--- ad_ntlm@current
+++ ad_ntlm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-294 · OWASP —
-> evidence: 78 items, 32 supported, 7 FP rules, 1 chains
+> evidence: 78 items, 43 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.
@@ -40,8 +40,8 @@
 
 ## Techniques (what to change)
 
-- :  _(merged 5 duplicate row(s))_
-  - Sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5d9e3c3c-3c3c-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level>
+- :  _(merged 16 duplicate row(s))_
+  - Sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec>
 - A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.
   - Sources: <https://attack.mitre.org/techniques/T1557/001/> · <https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py>
```
