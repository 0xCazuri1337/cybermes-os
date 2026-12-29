# Methodology — NTLM Authentication Weaknesses

> Derived from 18 verified items. Regenerate with `python -m wks.methodgen --class ad_ntlm --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.

**References.** CWE-294

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**SMB signing bypass via NTLM relay enables file share access and code execution**

SMB signing is a key defense against NTLM relay, but can be bypassed: (1) SMB signing not required - default on clients, not servers. If server doesn't require signing, relay works. (2) SMBv1 vs SMBv2/3 - signing behavior differs. (3) Null session relay - anonymous connections may not enforce signing. (4) Cross-protocol relay - HTTP->SMB where SMB signing not enforced on HTTP endpoint. Attack: (1) Capture NetNTLM via Responder/mitm6, (2) Relay to SMB share with ntlmrelayx.py -smb2support, (3) Access files, write payloads, execute via scheduled tasks/WMI. Tools: ntlmrelayx.py (SMB relay), CrackMapExec (SMB enum), Impacket (psexec, smbexec, wmiexec). Detection: Event ID 5145 (SMB share access), 4624 (logon type 3), SMB signing mismatch. Mitigation: Require SMB signing on ALL systems (GPO: Microsoft network server: Digitally sign communications = Always), disable SMBv1, enable EPA for SMB.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [bounty-smb-relay](local://bounty-smb-relay); [cme-smb-github](local://cme-smb-github); [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-ad/)

**Net-NTLM hash extraction from LSASS: dump authentication hashes for offline cracking/relay**

Net-NTLM extraction from LSASS chain: (1) Attacker gains local admin/SYSTEM on domain-joined machine, (2) Dump LSASS memory: procdump, comsvcs.dll, werfault, Task Manager, (3) Extract Net-NTLM hashes (NTLMv1/v2 challenge-response pairs), (4) Tools: mimikatz (sekurlsa::logonpasswords), pypykatz, lsaDump, (5) Use hashes for: pass-the-hash (NTLMv1), relay (NTLMv2), offline cracking, (6) Impact: Lateral movement, privilege escalation, (7) Real-world: Standard post-exploitation step, (8) CVE: N/A (post-exploit), (9) Prevention: Credential Guard (VBS), LSASS protection (RunAsPPL), restrict local admin, monitor LSASS access.

- *Disproof:* Prevention measures implemented: Credential Guard
- *Evidence:* high_confidence — [davenport.sourceforge.net](https://davenport.sourceforge.net/ntlm.html); [github.com](https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-overview)

**NTLM MIC bypass via reflection attack: reflect challenge back to client to compute valid MIC**

NTLM MIC reflection bypass chain: (1) Attacker intercepts NTLM Type 2 challenge from server to client, (2) Attacker reflects challenge back to client as Type 2 from fake server, (3) Client computes response + MIC using reflected challenge, (4) Attacker captures valid MIC for original challenge, (5) Attacker relays to original server with valid MIC, (6) Tools: custom NTLM proxy, ntlmrelayx with reflection, (7) Impact: MIC bypass, relay without Session Security, (8) Real-world: Theoretical but demonstrated in lab, (9) CVE: N/A (protocol), (10) Prevention: Channel Binding Tokens (EPA), TLS with server cert validation, mutual TLS.

- *Disproof:* Prevention measures implemented: Channel Binding Tokens
- *Evidence:* high_confidence — [davenport.sourceforge.net](https://davenport.sourceforge.net/ntlm.html); [en.wikipedia.org](https://en.wikipedia.org/wiki/Reflection_attack); [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/impacket/ntlm.py)

**NTLM relay attacks capture authentication and forward to target systems for lateral movement**

NTLM relay (also called NTLM reflection or credential relay) is a fundamental AD attack where an attacker intercepts NTLM authentication and forwards it to another system. Attack chain: (1) Position attacker between victim and target (MITM, LLMNR/NBT-NS poisoning, DHCPv6 takeover), (2) Victim authenticates to attacker via NTLM, (3) Attacker relays NTLM challenge-response to target system, (4) Target accepts authentication as victim. Tools: ntlmrelayx.py (Impacket), Responder, mitm6 (DHCPv6), PetitPotam (coercion). Coercion techniques force authentication: PetitPotam (EFSRPC), PrinterBug (MS-RPRN), ShadowCoerce (MS-FSRVP), Coercer. Mitigation: Enable EPA (Extended Protection for Authentication), disable NTLM where possible, require signing (SMB signing, LDAP signing), network segmentation, monitor for relay indicators.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [bounty-ntlm-stats](local://bounty-ntlm-stats); [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-pre-auth/); [github.com](https://github.com/topotam/PetitPotam)

**Comprehensive NTLM hardening: disable NTLM, enable EPA/signing, network segmentation, monitoring**

Comprehensive NTLM hardening strategy: (1) Disable NTLM entirely where possible: GPO 'Network security: Restrict NTLM' = Deny all, (2) If NTLM required: Enable EPA on ALL services (IIS, SMB, LDAP, SMTP, IMAP, POP3, RDP), (3) Require signing: SMB signing (client + server), LDAP signing, (4) Set LAN Manager Auth Level = 5 (NTLMv2 only), (5) Disable LLMNR/NBT-NS via GPO, (6) Disable IPv6/DHCPv6 if unused (mitm6), (6) Disable Print Spooler, EFSRPC, FSRVP if not needed, (7) Network segmentation: block 445 outbound, isolate DCs, (8) Tiered administration: separate admin workstations, (9) Monitoring: Event forwarding, Sysmon, Defender for Identity, (10) Password policy: 15+ chars, rotation, banned lists. Testing: ntlmrelayx against hardened env should fail. Tools: CrackMapExec for enum, ntlmrelayx for testing, Responder for capture testing.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [cme-ntlm-enum](local://cme-ntlm-enum); [github.com](https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview)

**NTLM Channel Binding Token (CBT) MITM: TLS channel bindings not validated allowing credential relay**

NTLM CBT MITM chain: (1) Client connects to server over TLS, (2) NTLM authentication includes Channel Binding Token (hash of TLS server certificate), (3) Server fails to validate CBT against actual TLS connection, (4) Attacker terminates TLS at proxy, establishes new TLS to server, (5) Relays NTLM without valid CBT, server accepts, (6) Tools: ntlmrelayx with --remove-mic, custom TLS proxy, (7) Impact: Credential relay across TLS boundaries, (8) Real-world: Many applications don't validate CBT (IIS, Exchange, custom), (9) CVE: CVE-2019-1040 (DropTheMIC), (10) Prevention: Enable EPA (Extended Protection for Authentication), validate CBT, require TLS client certs.

- *Disproof:* Prevention measures implemented: Enable EPA
- *Evidence:* high_confidence — [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/secauthn/extended-protection-for-authentication); [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-1040)

**NetNTLM hashes captured via LLMNR/NBT-NS poisoning, DHCPv6, or coercion can be cracked offline or relayed**

NetNTLM hash capture is the primary goal of many AD attacks. NetNTLMv2 format: username::domain:server_challenge:NTProofStr:client_challenge. Capture vectors: (1) LLMNR/NBT-NS poisoning (Responder) - responds to broadcast name queries, (2) DHCPv6 takeover (mitm6) - rogue DHCPv6 server sets attacker as DNS/WPAD, (3) WPAD/PAC file proxy auth - browsers authenticate to proxy, (4) Coercion (PetitPotam, PrinterBug, ShadowCoerce) - force auth to attacker, (5) SMB relay to attacker-controlled share. Tools: Responder (LLMNR/NBT-NS), mitm6 (DHCPv6), Inveigh (PowerShell LLMNR/NBT-NS), ntlmrelayx (relay). Cracking: hashcat -m 5600 (NetNTLMv2), requires server/client challenges. Mitigation: Disable LLMNR/NBT-NS via GPO, disable IPv6/DHCPv6 if unused, enable EPA, require SMB signing, block outbound SMB (445) to internet.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [github.com](https://github.com/fox-it/mitm6); [hashcat-netntlmv2](local://hashcat-netntlmv2); [hashcat.net](https://hashcat.net/wiki/doku.php?id=example_hashes)

**Authentication coercion (PetitPotam, PrinterBug, ShadowCoerce, Coercer) forces targets to authenticate to attacker**

Coercion techniques force Windows hosts to authenticate to attacker-controlled systems, enabling relay without victim interaction. Major techniques: (1) PetitPotam (CVE-2021-36942/CVE-2022-26923) - MS-EFSRPC EfsRpcOpenFileRaw triggers DC auth to attacker, (2) PrinterBug (MS-RPRN) - RpcRemoteFindFirstPrinterChangeNotification forces print server auth, (3) ShadowCoerce (MS-FSRVP) - FsRpcCreateSnapshot triggers file server auth, (4) Coercer - Unified tool for all coercion methods, (5) DFSCoerce - DFS RPC triggers auth, (6) RemotePotato0 - Local privilege escalation via DCOM/RPC. Tools: PetitPotam.py, PrinterBug.py, ShadowCoerce.py, Coercer.py, RemotePotato0.exe. Mitigation: Patch CVE-2021-36942, CVE-2022-26923, disable unused RPC interfaces (EFSRPC, Print Spooler, FSRVP), enable EPA, network segmentation, monitor RPC calls.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [coercer-github](local://coercer-github); [github.com](https://github.com/topotam/PetitPotam); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay)

**NTLM relay to LDAP enables domain enumeration, object modification, and privilege escalation**

LDAP relay is one of the most impactful NTLM relay targets. LDAP runs on 389 (plaintext/StartTLS) and 636 (LDAPS). Attack: (1) Capture NetNTLM, (2) Relay to LDAP with ntlmrelayx.py -ldap, (3) Enumerate domain (users, groups, computers, GPOs, trusts), (4) Modify objects (add user to Domain Admins, modify GPO, create shadow credentials), (5) Escalate privileges. LDAP signing (LDAP server signing requirements) mitigates but is often not enforced. Tools: ntlmrelayx.py (-ldap, --escalate-user, --add-computer), ldapdomaindump, BloodHound (post-relay enum). Coercion: PetitPotam forces DC to authenticate to attacker, relay back to DC LDAP for domain compromise. Mitigation: Enable LDAP signing (Domain Controller: LDAP server signing requirements = Require signing), enable LDAPS (636), disable LDAP on 389, EPA for LDAP, monitor LDAP modifications.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [bounty-ldap-relay](local://bounty-ldap-relay); [github.com](https://github.com/topotam/PetitPotam); [hackerone.com](https://hackerone.com/reports?querystring=LDAP%20relay)

**NTLM cross-protocol relay: SMB to HTTP/HTTPS relay for web application access**

NTLM cross-protocol relay chain: (1) Victim authenticates to attacker-controlled SMB server (Responder, mitm6), (2) Attacker relays NTLM authentication to target web application (HTTP/HTTPS), (3) Target accepts NTLM over HTTP (IIS, Exchange, SharePoint, custom apps), (4) Attacker gains authenticated session on web app, (5) Tools: ntlmrelayx -t http://target, mitm6 + ntlmrelayx, (6) Impact: Web app access, OWA, SharePoint, API access, (7) Real-world: Common in AD environments with web apps using Windows Auth, (8) CVE: N/A (protocol), (9) Prevention: Disable NTLM on web apps (use Kerberos/Negotiate), EPA, CBT validation, network segmentation, SMB signing.

- *Disproof:* Prevention measures implemented: Disable NTLM on web apps
- *Evidence:* high_confidence — [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/exchange/security/extended-protection?view=exchserver-2019)

**NTLMv1 downgrade persistence: legacy clients/servers force NTLMv1 enabling pass-the-hash**

NTLMv1 downgrade chain: (1) Legacy application or OS defaults to NTLMv1 (LM/NTLM), (2) Attacker forces downgrade via negotiation flags manipulation, (3) NTLMv1 uses DES-based crypto, vulnerable to pass-the-hash, (4) No MIC, no session security, no CBT, (5) Tools: ntlmrelayx, Responder, hashcat for NTLMv1 cracking, (6) Impact: Credential theft, pass-the-hash, relay, (7) Real-world: Windows Server 2003, old Linux Samba, legacy apps, (8) CVE: N/A (protocol weakness), (9) Prevention: Disable NTLMv1 via Group Policy (LanMan auth level 5), enforce NTLMv2 only, audit NTLMv1 usage.

- *Disproof:* Prevention measures implemented: Disable NTLMv1 via Group Policy
- *Evidence:* high_confidence — [github.com](https://github.com/lgandx/Responder); [hashcat.net](https://hashcat.net/wiki/doku.php?id=example_hashes); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level)

**NTLMv2 Session Security bypass: disable signing/sealing requirements via server configuration**

NTLMv2 Session Security bypass chain: (1) Server configured with NTLMv2 but Session Security (signing/sealing) not enforced, (2) Attacker negotiates NTLMv2 without signing/sealing, (3) Man-in-the-middle can modify NTLM messages, (4) Relay attacks possible without MIC validation, (5) Tools: ntlmrelayx, mitm6, custom NTLM proxy, (6) Impact: Credential relay, authentication bypass, (7) Real-world: Many servers enable NTLMv2 but disable Session Security, (8) CVE: N/A (config), (9) Prevention: Require NTLMv2 Session Security (signing/sealing), enforce via Group Policy, disable NTLMv1.

- *Disproof:* Prevention measures implemented: Require NTLMv2 Session Security
- *Evidence:* high_confidence — [davenport.sourceforge.net](https://davenport.sourceforge.net/ntlm.html); [github.com](https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-ntlm)

**Detecting NTLM relay and coercion via Windows Event Logs, network traffic, and EDR telemetry**

Detection and monitoring for NTLM attacks: Event Logs: (1) 4624 Logon Type 3 (network) from unusual IPs, (2) 4625 Failed logons with NTLM, (3) 5145 SMB share access, (4) 5140 Network share access, (5) 4776 NTLM authentication (domain controller). Network: (1) SMB traffic to unusual ports/hosts, (2) NTLM challenge-response patterns, (3) LLMNR/NBT-NS broadcast storms, (4) DHCPv6 rogue server. EDR: (1) Process creation (ntlmrelayx, Responder, PetitPotam), (2) Network connections from suspicious processes, (3) LSASS access (sekurlsa, mimikatz). Tools: Windows Event Forwarding, Sysmon (Event ID 3 network connect, 10 process access), Zeek/Suricata NTLM parsers, Microsoft Defender for Identity. Mitigation: Enable audit policies (Audit Logon Events, Audit Object Access), deploy Sysmon, monitor for coercion RPC calls (EFSRPC, Print Spooler).

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [coercion-rpc-monitor](local://coercion-rpc-monitor); [defender-identity](local://defender-identity); [event-ids-ntlm](local://event-ids-ntlm)

**NTLM relay to HTTP/HTTPS endpoints enables web application compromise and API access**

HTTP NTLM relay targets web applications using Windows Integrated Authentication (Negotiate/NTLM). Common targets: Outlook Web Access (OWA), Exchange EWS/Autodiscover, SharePoint, SQL Reporting Services, custom IIS apps. Attack: (1) Capture NetNTLM, (2) Relay to HTTP endpoint with ntlmrelayx.py -http, (3) Access web app as victim, (4) Extract emails, documents, config, (5) Chain to further attacks (Exchange delegate access, SharePoint RCE). Tools: ntlmrelayx.py (-http, -smb2support for WebDAV), Responder (HTTP capture), mitm6 (WPAD -> HTTP relay). Mitigation: Enable EPA on IIS (Extended Protection for Authentication), require HTTPS, disable NTLM on web apps (use Kerberos/Negotiate with Kerberos), configure authentication per-application.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [bounty-http-relay](local://bounty-http-relay); [dirkjanm.io](https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/); [exchange-ntlm-relay](local://exchange-ntlm-relay)

**Forcing NTLMv1 or LM authentication enables offline cracking due to weak cryptography**

NTLM version downgrade attacks force clients to use weaker NTLMv1 or LM authentication instead of NTLMv2. NTLMv1 uses DES encryption (56-bit key) vulnerable to offline cracking. LM uses two 7-byte DES hashes (effectively 56-bit each). Attack: (1) MITM position between client and server, (2) Modify negotiate flags to remove NTLMv2 support, (3) Server falls back to NTLMv1/LM, (4) Capture challenge-response, (5) Crack offline with hashcat/John. Tools: Responder (downgrade mode), ntlmrelayx (--remove-mic), hashcat (-m 5500 NTLMv1, -m 3000 LM). Detection: Monitor for NTLMv1/LM auth in logs (Event ID 4624 with NtLmSsp). Mitigation: Disable LM/NTLMv1 via Group Policy (Network security: LAN Manager authentication level = Send NTLMv2 response only), enable EPA, monitor authentication versions.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [blog.stealthbits.com](https://blog.stealthbits.com/what-is-ntlmv2/); [github.com](https://github.com/lgandx/Responder); [hashcat-modes](local://hashcat-modes)

**Cross-protocol NTLM relay (HTTP->SMB, SMB->LDAP, LDAP->HTTP) bypasses protocol-specific defenses**

Cross-protocol relay exploits differences in NTLM implementation and defense enforcement across protocols. Common chains: (1) HTTP -> SMB: Victim auths to malicious HTTP server, relay to SMB for file write/execution, (2) SMB -> LDAP: Coerce SMB auth, relay to LDAP for domain enum/modification, (3) LDAP -> HTTP: Relay LDAP auth to web apps (OWA, SharePoint), (4) SMTP/IMAP -> SMB/LDAP: Relay mail client auth. Key insight: EPA/channel binding is per-protocol. HTTP EPA doesn't protect SMB. Tools: ntlmrelayx.py supports multi-protocol relay (-http -smb -ldap simultaneously). Mitigation: Enable EPA on ALL protocols (HTTP, SMB, LDAP, SMTP, IMAP, POP3), require signing everywhere, disable NTLM where possible, network segmentation between protocol tiers.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [bounty-cross-protocol](local://bounty-cross-protocol); [cross-protocol-research](local://cross-protocol-research); [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-ad/)

**Offline NetNTLMv2 cracking with hashcat/John enables credential recovery for lateral movement**

Offline cracking of captured NetNTLMv2 hashes recovers plaintext passwords for reuse. NetNTLMv2 format: user::domain:server_challenge:NTProofStr:client_challenge. Cracking approach: (1) Dictionary attack with rockyou, custom wordlists (hashcat -a 0), (2) Rule-based attack (hashcat -a 0 -r rules/best64.rule), (3) Mask attack for known patterns (hashcat -a 3), (4) Hybrid (dict+mask), (5) Rainbow tables (less effective for NTLMv2). Tools: hashcat (-m 5600 NetNTLMv2), John the Ripper (format=netntlmv2), hashcat-utils (netntlmv2 to hccapx). GPU acceleration critical: RTX 4090 ~50 GH/s NTLMv2. Mitigation: Enforce long/complex passwords (15+ chars), password rotation, monitor for hash capture (Event ID 4624 logon type 3 from unusual sources), enable EPA to prevent capture.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [bounty-hash-crack](local://bounty-hash-crack); [hackerone.com](https://hackerone.com/reports?querystring=hash%20cracking); [hashcat-netntlmv2-perf](local://hashcat-netntlmv2-perf)

**NTLM Message Integrity Check (MIC) bypass enables relay against patched systems**

NTLM MIC (Message Integrity Check) was introduced to prevent relay attacks by binding the authentication to the TLS channel (EPA). However, several bypasses exist: (1) CVE-2019-1040 (Drop the MIC) - remove MIC from NTLM_AUTHENTICATE, server may accept if EPA not enforced, (2) CVE-2019-1019 (MIC validation bypass) - crafted MIC accepted by vulnerable servers, (3) Channel binding bypass - attacker terminates TLS at proxy, establishes new TLS to target, (4) Cross-protocol relay - relay from HTTP to SMB/LDAP where MIC validation differs. Tools: ntlmrelayx.py (--remove-mic), Responder (MIC handling). Mitigation: Enforce EPA on all services (LDAP, SMB, HTTP, IMAP, SMTP), require TLS for authentication, patch CVE-2019-1040/1019, monitor for missing MIC in auth logs.

- *Disproof:* NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
- *Evidence:* high_confidence — [cve-2019-1019](local://cve-2019-1019); [cve-2019-1040](local://cve-2019-1040); [dirkjanm.io](https://dirkjanm.io/ntlm-relay-attacks-pre-auth/)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
