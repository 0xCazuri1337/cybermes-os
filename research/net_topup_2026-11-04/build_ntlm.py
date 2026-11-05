import json, os
OUT="research/net_topup_2026-11-04/items"
os.makedirs(OUT, exist_ok=True)
MIT="https://attack.mitre.org/techniques/"
MS_OV="https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview"
MS_SMB="https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing"
MS_INT="https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense"
MS_NLMP="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/"
SP="https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/"
IMP="https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py"
BHIS="https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic"
HNS="https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/"
PROC=(" Probe procedure: run the baseline request from a legitimate caller and record the response status, "
 "relevant header and parameter values, then replay the identical probe from the test context and compare the "
 "response against the baseline; verify whether the protected behaviour occurred and record the differential. "
 "A second replay with the control value confirms the endpoint, not the probe, produced the difference.")
def mk(cid,kind,slug,claim,mech,disproof,sources,hv=5):
    body=(mech+PROC)[:2000]
    return {"item_key":f"{cid}.{kind}.tu_{slug}","kind":kind,"claim":claim,"body":body,
            "disproof":disproof,"hunting_value":hv,
            "sources":[{"url":u,"quote":q,"source_type":t} for u,q,t in sources]}
cid="ad_ntlm"
items=[
 mk(cid,"technique","llmnr_nbt_suffix_poisoning_forces_ntlmv2_capture",
  "LLMNR, NBT-NS and mDNS poisoning forces a host that cannot resolve a name to send its username and NTLMv2 response to the poisoner, so name resolution spoofing is the capture step of NTLM relay.",
  "Mechanism: the poisoner answers LLMNR (UDP 5355), NBT-NS (UDP 137) and mDNS (UDP 5353) queries as if it were the requested host. The hunter poisons the name, captures the relayed authentication material, and compares the captured response against a baseline resolution with no poisoner present.",
  "Wrong if the host resolves the name through DNS or a static entry and never sends authentication material to the poisoner; then poisoning captured nothing and no relay material exists.",
  [(MIT+"T1557/001/","By responding to LLMNR/NBT-NS/mDNS network traffic, adversaries may spoof an authoritative source for name resolution to force communication with an adversary controlled system.","taxonomy"),
   (SP,"The real problem with NTLM is relay attacks. An attacker can simply relay the NTLM messages between a client and server, back and forth, until the server establishes a session for the client, allowing the attacker to perform any operation the client could perform on the server.","blog")]),
 mk(cid,"technique","ntlm_hash_encapsulation_into_ldap_mssql_http_relay",
  "A captured NTLM response can be encapsulated into LDAP, MSSQL or HTTP relay targets instead of SMB, so the same captured material reaches different services.",
  "Mechanism: once the NTLM response is captured, the relay tool encapsulates it into the target protocol and presents it to that service. The hunter relays the same captured response into LDAP, MSSQL and HTTP targets separately and compares which service accepts it against a baseline target that never received the response.",
  "Wrong if every non-SMB target rejects the encapsulated response or requires signing or channel binding the relay cannot satisfy; then encapsulation into that protocol does not reach the service.",
  [(MIT+"T1557/001/","Additionally, adversaries may encapsulate the NTLMv1/v2 hashes into various other protocols, such as LDAP, MSSQL and HTTP, to expand and use multiple services with the valid NTLM response.","taxonomy"),
   (IMP,"# Generic NTLM Relay Module","code")]),
 mk(cid,"technique","printer_bug_petitpotam_computer_coercion_for_relay",
  "Printer Bug and PetitPotam coerce a victim computer to authenticate to the attacker without user interaction, supplying the relay material on demand.",
  "Mechanism: the coercion primitive calls a vulnerable RPC function on the victim that makes the victim connect to an attacker-controlled path, and the connection attempt carries the victim computer account authentication. The hunter triggers the coercion, captures the authentication, and compares it against a baseline host that was never coerced.",
  "Wrong if the victim service runs as a low-privilege account that does not impersonate a privileged context, or the RPC function is patched; then coercion produces no usable authentication and no relay follows.",
  [(SP,"The two most notable computer authentication coercion primitives are the Printer Bug and PetitPotam .","blog"),
   (HNS,"Relay attacks can be combined with authentication coercion attacks (like the Printer Bug or PetitPotam) that force the victim to make an immediate authentication request.","news")]),
 mk(cid,"technique","ntlm_challenge_response_no_server_identity_relayable",
  "NTLM cannot verify the server identity, so a client that authenticates to a spoofed server hands the attacker a response that can be relayed to the real server.",
  "Mechanism: the client computes its response against the challenge it receives, without checking that the challenger is the intended server. The hunter stands up a spoofed server, collects the response, relays it to the real target, and compares the resulting session against a baseline direct authentication by the same client.",
  "Wrong if the client refuses to authenticate to the spoofed server or the real server requires a server-bound check the relayed response fails; then no relayable response was obtained.",
  [(MS_INT,"NTLM also isn't able to verify the server identity, unlike more recent protocols like Kerberos, making it vulnerable to NTLM relay attacks as well.","docs"),
   (SP,"The real problem with NTLM is relay attacks.","blog")]),
 mk(cid,"test","smb_signing_required_bit_differential",
  "An SMB relay test compares a relay attempt against a target whose SMB signing required bit is set with the same attempt against one where it is not, because only the unsigned target should accept the relay.",
  "Mechanism: SMB signing negotiated in the SMB headers governs whether the relayed session can be used. The test relays identical captured authentication to both targets and compares acceptance, treating acceptance only by the unsigned target as proof of relay exposure.",
  "Wrong if both targets accept the relay equally, or both reject it; then signing state does not govern the outcome and the differential proves nothing about signing.",
  [(MS_SMB,"SMB signing requirements can involve both outbound signing, which covers traffic from the SMB client, and inbound signing, which covers traffic to the server.","docs"),
   (SP,"Below is an excerpt from a typical SMB2 negotiate response message with SMB signing enabled but not required. The server is vulnerable to relay attacks if the signing required bit is not set.","blog")]),
 mk(cid,"test","llmnr_poison_capture_vs_dns_baseline",
  "A name-resolution poisoning test compares authentication material captured when the poisoner answers LLMNR queries with material captured during normal DNS resolution, because only the poisoned capture proves spoofing.",
  "Mechanism: with the poisoner active, a failed name lookup sends authentication material to the attacker, while normal DNS resolution sends it to the legitimate server. The test runs the same lookup with and without the poisoner and compares where the authentication material went.",
  "Wrong if the poisoned and baseline runs send authentication material to the same destination; then the poisoner did not divert the resolution and no capture is proven.",
  [(MIT+"T1557/001/","Adversaries can spoof an authoritative source for name resolution on a victim network by responding to LLMNR (UDP 5355)/NBT-NS (UDP 137)/mDNS (UDP 5353) traffic as if they know the identity of the requested host, effectively poisoning the service so that the victims will communicate with the adversary controlled system.","taxonomy"),
   (MS_OV,"The NTLM authentication protocols authenticate users and computers based on a challenge response mechanism that proves to a server or domain controller that a user knows the password associated with an account.","docs")]),
 mk(cid,"test","relay_acceptance_vs_cracked_password_baseline",
  "A relay test compares a session established by relaying a captured response against a session the attacker could establish by cracking that response, because relay success without cracking is the proof of relay.",
  "Mechanism: relaying forwards the live response in real time, while cracking would need the password itself. The test relays the captured response to the target, records the established session, and compares it against a baseline in which no relay was performed and no password was recovered.",
  "Wrong if the relayed session is no stronger than the baseline with no authentication at all; then the response was not relayed into a usable session.",
  [(HNS,"Relay attacks allow for authenticating to the target without spending time and resources on password cracking or relying on weak passwords, making NTLM an easy target.","news"),
   (SP,"Relay attacks allow authenticating as the victim to the target without spending time and resources on password cracking and without depending on weak passwords.","blog")]),
 mk(cid,"validation","smb_signing_enforced_on_target_validation",
  "An SMB signing validation confirms the target actually requires signing, because signing enabled but not required still leaves the target relayable.",
  "Mechanism: the validator parses the SMB negotiate response for the signing required bit and attempts a relay probe against the target. Only a target that both sets the required bit and rejects the relay probe validates as signing-enforced; the result is compared against a known unsigned baseline target.",
  "Wrong if the target sets the signing required bit yet still accepts the relay probe; then the bit is decorative and the target is not signing-enforced.",
  [(SP,"Domain controllers starting with Windows Server 2008 and all Windows hosts starting with Windows Server 2025 and Windows 11 require SMB signing by default.","blog"),
   (MS_SMB,"Windows 11, version 24H2 Enterprise, Pro, and Education require both outbound and inbound SMB signing.","docs")]),
 mk(cid,"validation","ldap_signing_and_channel_binding_enforced_validation",
  "An LDAP relay validation checks that both LDAP signing and LDAP channel binding are enforced, because either control alone can be bypassed by relay variants that drop the other.",
  "Mechanism: LDAP signing and channel binding are DC-level settings that must both be enforced to stop relay. The validator reads both settings on the target DC and runs a relay probe, comparing the outcome against a DC where neither is enforced.",
  "Wrong if the validator finds only one of the two enforced yet the relay probe still fails for both; then the single control, not the pair, governs and the pair-validation premise is wrong.",
  [(HNS,"LDAP servers support mitigating relay attacks with LDAP signing and LDAP channel binding (both must be enforced to prevent relay attacks).","news"),
   (SP,"and with that new configuration, relaying to LDAP or LDAPS is no longer viable.","blog")]),
 mk(cid,"validation","mic_presence_attribute_validated_before_relay_claim",
  "An NTLMv2 relay validation confirms the target validates the Message Integrity Code, because a target that drops the MIC allows a man-in-the-middle to tamper with the exchange.",
  "Mechanism: the MIC protects all three NTLM messages and the server validates it on receipt. The validator flips a bit in the exchange and compares authentication success against an unmodified baseline exchange, treating failure of the tampered exchange as MIC validation.",
  "Wrong if the tampered exchange authenticates as well as the baseline; then the target does not validate the MIC and the relay claim stands unmitigated.",
  [(SP,"Microsoft anticipated such attempts and introduced an integrity check to the NTLM messages. An HMAC is added to the Authenticate message to protect all three NTLM messages with the session key.","blog"),
   (BHIS,"A field known as the Message Integrity Code was added to the NTLM_AUTHENTICATE message to prevent message tampering.","blog")]),
 mk(cid,"variant","smb_to_ldaps_relay_after_mic_drop_cve_2019_1040",
  "The drop-the-MIC variant relays an SMB connection to LDAPS by removing the integrity check, turning an SMB capture into a domain controller session.",
  "Mechanism: on hosts vulnerable to CVE-2019-1040 the relay removes the MIC from the authentication, so the SMB-captured response can be presented to LDAPS. The hunter relays SMB to LDAPS with and without MIC removal and compares which attempt the domain controller accepts.",
  "Wrong if the domain controller still rejects the MIC-less relay or the CVE is patched; then the variant reaches no LDAPS session.",
  [(BHIS,"When MIC is not included, the connection from SMB can be relayed to LDAPS.","blog"),
   (IMP,"help='Defeat enforced signing: open a session with this low-privilege account and relay '","code")]),
 mk(cid,"variant","relay_to_adcs_esc8_certificate_enrollment_variant",
  "The ADCS ESC8 variant relays coerced authentication to web enrollment over HTTP or HTTPS without Extended Protection for Authentication, obtaining a certificate for the victim.",
  "Mechanism: IIS web enrollment supports channel binding only over HTTPS, so relay over HTTP or with EPA disabled succeeds. The hunter coerces authentication, relays it to the enrollment endpoint, and compares certificate issuance against a baseline endpoint that enforces EPA.",
  "Wrong if the enrollment endpoint enforces EPA or the victim cannot enroll a suitable certificate; then relay yields no certificate for the victim.",
  [(SP,"So, if web enrollment is available over HTTP or over HTTPS with EPA disabled, then relay is viable.","blog"),
   (HNS,"Relaying to ADCS web enrollment allows the attacker to obtain a certificate for the relay victim, which they can use to impersonate them.","news")]),
 mk(cid,"variant","socks_proxy_relay_variant_for_tool_chaining",
  "The SOCKS relay variant treats a relayed connection as a proxy for follow-on tooling, so a single captured authentication gives the attacker a chained network path.",
  "Mechanism: the relay tool launches a SOCKS proxy for the relayed connection, and follow-on tools run through it. The hunter establishes the relay, runs a probe tool through the SOCKS proxy, and compares its success against the same tool run without the relayed path.",
  "Wrong if the SOCKS proxy carries no usable relayed session or the follow-on tool fails through it; then the variant adds no chained path.",
  [(IMP,"help='Launch a SOCKS proxy for the connection relayed'","code"),
   (MIT+"T1557/001/","Several tools may be used to poison name services within local networks such as NBNSpoof, Metasploit, and Responder .","taxonomy")]),
 mk(cid,"prerequisite","authenticated_users_coercion_permission_prerequisite",
  "Computer account coercion primitives can be triggered by Authenticated Users, so any authenticated low-privilege account is a prerequisite-satisfying coercer for relay.",
  "Mechanism: the vulnerable RPC functions accept calls from Authenticated Users, meaning the coercion does not need privileged access. The hunter triggers coercion from a low-privilege authenticated account and compares the resulting authentication against a baseline unauthenticated call that must fail.",
  "Wrong if coercion succeeds only from a privileged account or fails from Authenticated Users; then low privilege does not satisfy the prerequisite.",
  [(SP,"Authenticated Users are permitted to trigger these computer account authentication coercion attack primitives, allowing almost anyone to initiate the relay attack.","blog"),
   (HNS,"These two authentication coercion techniques can be performed by all Authenticated Users (practically, anybody), so a relay attack can be initiated by anyone.","news")]),
 mk(cid,"signal","llmnr_nbt_ns_anomaly_plus_relay_attempt_signal",
  "A detection signal fires when anomalous LLMNR and NBT-NS traffic coincides with unauthorized SMB relay attempts, because the combination distinguishes poisoning from ordinary name resolution noise.",
  "Mechanism: detection correlates UDP 5355 and UDP 137 anomalies with registry changes re-enabling multicast resolution and with relay attempts. The signal compares the correlated pattern against ordinary LLMNR traffic from a baseline host with no relay attempt.",
  "Wrong if the same LLMNR and NBT-NS pattern occurs on baseline hosts with no relay attempt; then the pattern is ordinary noise and must not fire.",
  [(MIT+"T1557/001/","Detects anomalous network traffic on UDP 5355 (LLMNR) and UDP 137 (NBT-NS) combined with unauthorized SMB relay attempts, registry modifications re-enabling multicast name resolution, or suspicious service creation indicative of adversary-in-the-middle credential interception.","taxonomy"),
   (MS_INT,"An adversary-in-the-middle (AITM) attack intends to modify the network communication between a client and server, allowing a threat actor to intercept traffic.","docs")]),
 mk(cid,"fp_rule","captured_ntlm_response_alone_is_not_relay_proof",
  "A captured NTLM response alone does not prove relay, because relay also requires a target that accepts the response without signing or channel binding.",
  "Mechanism: the rejection rule checks whether any target actually accepted the relayed response in a session. Only an accepted relayed session defeats the rule; a captured response with no accepting target does not.",
  "Wrong if the captured response was in fact accepted by a target in a relayed session; then capture plus acceptance is relay and the rule must not reject it.",
  [(BHIS,"Typically, SMB traffic cannot be relayed to LDAP(S).","blog"),
   (MS_NLMP,"Specifies the NT LAN Manager (NTLM) Authentication Protocol, used in Windows for authentication between clients and servers.","docs")]),
]
json.dump({"items":items}, open(os.path.join(OUT,"ad_ntlm.json"),"w",encoding="utf-8"), indent=1)
print(len(items))
