<!-- GENERATED from db/wks.db — do not edit -->
# NTLM Authentication Weaknesses

> surface: `ad` · CWE: CWE-294 · OWASP: —
> maturity: **researching** — 18 items, 18 supported, 0 FP rules, 0 chains

An NTLM challenge can be relayed to a second service, or a captured hash replayed, because NTLM authenticates the connection rather than the channel to it.

**Aliases:** ntlm, ntlmv1, relay, ntlm relay, name piping, named pipe, nbns spoofing, smb relay, responder

## Technique

- **SMB signing bypass via NTLM relay enables file share access and code execution**  
  `high_confidence` · score 0.89 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec> · <https://hackerone.com/reports?querystring=SMB%20relay> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview> · <local://bounty-smb-relay> · <local://cme-smb-github> · <local://ms-smb-signing> · <local://ntlmrelayx-smb> · <local://smb-relay-rce>
- **Net-NTLM hash extraction from LSASS: dump authentication hashes for offline cracking/relay**  
  `high_confidence` · score 0.8625 · disproved by: Prevention measures implemented: Credential Guard 
  sources: <https://davenport.sourceforge.net/ntlm.html> · <https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa> · <https://github.com/skelsec/pypykatz> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection> · <https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-overview>
- **NTLM MIC bypass via reflection attack: reflect challenge back to client to compute valid MIC**  
  `high_confidence` · score 0.8625 · disproved by: Prevention measures implemented: Channel Binding Tokens 
  sources: <https://davenport.sourceforge.net/ntlm.html> · <https://en.wikipedia.org/wiki/Reflection_attack> · <https://github.com/SecureAuthCorp/impacket/blob/master/impacket/ntlm.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/0e8e0e2e-8b4b-4e8b-b0e0-8e0e8b4b8e0e> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/extended-protection-for-authentication>
- **NTLM relay attacks capture authentication and forward to target systems for lateral movement**  
  `high_confidence` · score 0.8625 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://dirkjanm.io/ntlm-relay-attacks-pre-auth/> · <https://github.com/fortra/impacket> · <https://github.com/topotam/PetitPotam> · <https://hackerone.com/reports?querystring=NTLM%20relay> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay> · <local://bounty-ntlm-stats> · <local://ms-ntlm-guidance> · <local://ntlmrelayx-impacket> · <local://petitpotam-github> · <local://preauth-relay>
- **Comprehensive NTLM hardening: disable NTLM, enable EPA/signing, network segmentation, monitoring**  
  `high_confidence` · score 0.854 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://pages.nist.gov/800-63-3/sp800-63b.html> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/porchetta-industries/CrackMapExec> · <https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/securing-privileged-access> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview> · <local://cme-ntlm-enum> · <local://ms-ntlm-hardening> · <local://nist-passwords> · <local://ntlmrelayx-test> · <local://tiered-admin>
- **NTLM Channel Binding Token (CBT) MITM: TLS channel bindings not validated allowing credential relay**  
  `high_confidence` · score 0.835 · disproved by: Prevention measures implemented: Enable EPA 
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/exchange/security/extended-protection?view=exchserver-2019> · <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/authentication/windowsauthentication/extendedprotection> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/extended-protection-for-authentication> · <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-1040>
- **NetNTLM hashes captured via LLMNR/NBT-NS poisoning, DHCPv6, or coercion can be cracked offline or relayed**  
  `high_confidence` · score 0.835 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://github.com/Kevin-Robertson/Inveigh> · <https://github.com/fox-it/mitm6> · <https://github.com/lgandx/Responder> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-overview> · <local://hashcat-netntlmv2> · <local://inveigh-github> · <local://mitm6-github> · <local://ms-netntlm-mitigation> · <local://responder-llmnr>
- **Authentication coercion (PetitPotam, PrinterBug, ShadowCoerce, Coercer) forces targets to authenticate to attacker**  
  `high_confidence` · score 0.835 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://github.com/ShutdownRepo/ShadowCoerce> · <https://github.com/leechristensen/SpoolSample> · <https://github.com/p0dalirius/Coercer> · <https://github.com/topotam/PetitPotam> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay> · <local://coercer-github> · <local://ms-coercion-mitigation> · <local://petitpotam-efsrpc> · <local://printerbug-github> · <local://shadowcoerce-github>
- **NTLM relay to LDAP enables domain enumeration, object modification, and privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/wh0amitz/ShadowCreds> · <https://hackerone.com/reports?querystring=LDAP%20relay> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding-token> · <local://bounty-ldap-relay> · <local://ms-ldap-signing> · <local://ntlmrelayx-ldap> · <local://petitpotam-ldap> · <local://shadow-creds-github>
- **NTLM cross-protocol relay: SMB to HTTP/HTTPS relay for web application access**  
  `high_confidence` · score 0.835 · disproved by: Prevention measures implemented: Disable NTLM on web apps 
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fox-it/mitm6> · <https://learn.microsoft.com/en-us/exchange/security/extended-protection?view=exchserver-2019> · <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/authentication/windowsauthentication/> · <https://learn.microsoft.com/en-us/sharepoint/security-for-sharepoint-server/authentication-overview>
- **NTLMv1 downgrade persistence: legacy clients/servers force NTLMv1 enabling pass-the-hash**  
  `high_confidence` · score 0.835 · disproved by: Prevention measures implemented: Disable NTLMv1 via Group Policy 
  sources: <https://github.com/lgandx/Responder> · <https://github.com/preempt/ntlm-info> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level> · <https://wiki.samba.org/index.php/Configuring_Samba_to_use_NTLMv2>
- **NTLMv2 Session Security bypass: disable signing/sealing requirements via server configuration**  
  `high_confidence` · score 0.835 · disproved by: Prevention measures implemented: Require NTLMv2 Session Security 
  sources: <https://davenport.sourceforge.net/ntlm.html> · <https://github.com/SecureAuthCorp/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fox-it/mitm6> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-ntlm>
- **Detecting NTLM relay and coercion via Windows Event Logs, network traffic, and EDR telemetry**  
  `high_confidence` · score 0.8265 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://github.com/SwiftOnSecurity/sysmon-config> · <https://github.com/zeek/zeek> · <https://learn.microsoft.com/en-us/defender-for-identity/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/ntlm/ntlm-relay> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624> · <local://coercion-rpc-monitor> · <local://defender-identity> · <local://event-ids-ntlm> · <local://sysmon-ntlm> · <local://zeek-ntlm>
- **NTLM relay to HTTP/HTTPS endpoints enables web application compromise and API access**  
  `high_confidence` · score 0.8265 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://hackerone.com/reports?querystring=HTTP%20NTLM%20relay> · <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/authentication/windowsauthentication/extendedprotection> · <local://bounty-http-relay> · <local://exchange-ntlm-relay> · <local://iis-epa-config> · <local://ntlmrelayx-http> · <local://sharepoint-relay>
- **Forcing NTLMv1 or LM authentication enables offline cracking due to weak cryptography**  
  `high_confidence` · score 0.8265 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://blog.stealthbits.com/what-is-ntlmv2/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/lgandx/Responder> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/lm-compatibility> · <local://hashcat-modes> · <local://ms-disable-lm> · <local://ntlm-versions> · <local://ntlmrelayx-downgrade> · <local://responder-github>
- **Cross-protocol NTLM relay (HTTP->SMB, SMB->LDAP, LDAP->HTTP) bypasses protocol-specific defenses**  
  `high_confidence` · score 0.799 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://dirkjanm.io/ntlm-relay-attacks-ad/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://hackerone.com/reports?querystring=cross-protocol%20relay> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/channel-binding-tokens> · <local://bounty-cross-protocol> · <local://cross-protocol-research> · <local://epa-per-protocol> · <local://ntlmrelayx-multi> · <local://smtp-imap-relay>
- **Offline NetNTLMv2 cracking with hashcat/John enables credential recovery for lateral movement**  
  `high_confidence` · score 0.799 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://hackerone.com/reports?querystring=hash%20cracking> · <https://hashcat.net/wiki/doku.php?id=example_hashes> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements> · <https://www.openwall.com/john/> · <local://bounty-hash-crack> · <local://hashcat-netntlmv2-perf> · <local://john-netntlmv2> · <local://netntlmv2-format> · <local://password-policy>
- **NTLM Message Integrity Check (MIC) bypass enables relay against patched systems**  
  `high_confidence` · score 0.799 · disproved by: NTLM relay mitigated (signing enforced, EPA, LDAP signing), SMB signing required, NTLM disabled where possible
  sources: <https://dirkjanm.io/ntlm-relay-attacks-pre-auth/> · <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://learn.microsoft.com/en-us/windows/win32/secauthn/channel-binding-tokens> · <https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1019> · <https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1040> · <local://cve-2019-1019> · <local://cve-2019-1040> · <local://epa-cbt> · <local://ntlmrelayx-mic> · <local://preauth-mic>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
