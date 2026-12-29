<!-- GENERATED from db/wks.db — do not edit -->
# LDAP as an Attack Surface

> surface: `ad` · CWE: CWE-90 · OWASP: —
> maturity: **mature** — 63 items, 45 supported, 6 FP rules, 1 chains

Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.

**Aliases:** ldap, ldap injection, ldap filter injection, null bind, anonymous bind, ldap signing, channel binding

## Prerequisite

- **Any domain-joined workstation, even without RSAT and without admin rights, can run full LDAP-backed Active Directory enumeration once Microsoft.ActiveDirectory.Management.dll is imported, so the prerequisite for AD discovery is network reachability to a DC rather than a privileged toolchain.**  
  `high_confidence` · score 0.874 · disproved by: A DC that logs and blocks the underlying LDAP bind/query operations from ordinary user workstations, or an environment where the AD Web Services / LDAP ports are unreachable from user segments, would refute the claim.
  sources: <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
- **An LDAP-based AD change finding is only testable after object-level directory-service auditing is confirmed on, because without it the pre-change state cannot be recovered.**  
  `high_confidence` · score 0.8355 · disproved by: If directory service object-level auditing was enabled and continuous at the time of the change, and the 4662-class record names the modifying principal, then the audit-trail prerequisite is not the limiting factor and the LDAP finding can be attributed without reconstruction.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Technique

- **An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **The LDAPMessage envelope carries the common fields required in every protocol exchange, so the message layer identifies which operation the directory will perform before any entry data is returned.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the malformed message is processed like the well-formed baseline and returns entries, so the protocol operation tag did not decide the action The distinguishing check is the session result for the malformed protocol operation versus the session result for the well-formed baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **An LDAP query constructed from externally influenced input without neutralizing special elements lets an attacker change the query the directory executes, which is the LDAP injection primitive.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the special-character search returns the same entries as the benign baseline and the entries match the never-matching control shape, so the input was treated as data and did not alter the query The distinguishing check is the entries returned for the special-character search versus the entries returned for the benign baseline search If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **An LDAP search filter is a structured query supplied by the client, so any code path that concatenates unescaped user input into a filter lets the input redefine the query rather than narrow it.**  
  `high_confidence` · score 0.8805 · disproved by: If a filter containing ')' and '*' returns the identical entry set as the escaped form, or the server rejects unbalanced filter syntax outright, then filter injection is not reachable on this path.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)**  
  `high_confidence` · score 0.799 · disproved by: LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
  sources: <https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/configure-ldaps> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-tls-1-2> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-channel-binding-token>
- **Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.**  
  `high_confidence` · score 0.764 · disproved by: LDAP ports are filtered or the server requires signing and rejects the query.
  sources: <https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services> · <https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration> · <https://tryhackme.com/room/adbasicenumeration>
- **Anonymous LDAP bind on a domain controller can expose user accounts, groups, and directory structure without credentials.**  
  `high_confidence` · score 0.743 · disproved by: Anonymous bind is disabled and returns insufficientAccessRights.
  sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://tryhackme.com/room/adbasicenumeration>
- **LDAP injection occurs when user input is concatenated into an LDAP filter, allowing an attacker to alter query logic and bypass authentication.**  
  `high_confidence` · score 0.743 · disproved by: Input is escaped per RFC 4515 or parameterized queries are used.
  sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://www.kayssel.com/newsletter/issue-30/>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch> · <https://ldapwiki.com/wiki/SASL%20GSSAPI> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/GhostPack/Certify> · <https://github.com/dirkjanm/PKINITtools> · <https://github.com/ly4k/Certipy> · <https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/cddmp/enum4linux-ng> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/0f6e31a3-c95d-4d56-9cb8-9b47d2e4e4e5> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/anonymous-ldap-operations-disabled>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/anonymous-ldap-operations-in-active-directory> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/dirkjanm/ldapdomaindump> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/secure-service-accounts> · <https://www.joeware.net/freetools/tools/adfind/index.htm>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/fwaeytens/dnsenum> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-scavenging> · <https://www.joeware.net/freetools/tools/adfind/index.htm>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/fdgc/GPOZa> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/secure-script-execution> · <https://www.joeware.net/freetools/tools/adfind/index.htm>
- **: **  
  `supported` · score 0.6165
  sources: <https://adsecurity.org/?p=1729> · <https://github.com/MichaelGrafnetter/DSInternals> · <https://github.com/fortra/impacket/blob/master/examples/secretsdump.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e> · <https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee7a711572>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/zyn3rgy/LdapRelayScan> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/channel-binding-token>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/ANSSI-FR/LDAPInjector> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.protocols.ldapconnection> · <https://owasp.org/www-community/attacks/LDAP_Injection> · <https://portswigger.net/web-security/ldap-injection> · <https://www.blackhat.com/docs/us-15/materials/us-15-Michaud-LDAP-Injection-Exploitation-And-Defense.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/joeware/adfind> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/maxpagesize-ldap-search>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://ldap3.readthedocs.io/en/latest/searches.html#paged-search> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-policies> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <https://www.openldap.org/doc/admin24/controls.html#Simple%20Paged%20Results>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fox-it/ldap-passback> · <https://github.com/lgandx/Responder> · <https://github.com/synacktiv/CVE-2022-27925> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/securing-devices>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/zyn3rgy/LdapRelayScan> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/channel-binding-token>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ldp> · <https://learn.microsoft.com/en-us/windows/win32/adschema/attributes-all> · <https://www.harmj0y.net/blog/activedirectory/custom-attributes-and-the-schema/> · <https://www.joeware.net/freetools/tools/adfind/index.htm>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/dafthack/ldap-password-spray> · <https://github.com/ropnop/kerbrute> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/18d8fbe8-a9d6-4f49-9d0c-062f4a7337e6> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-channel-binding-token>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/trusts/trust-management> · <https://www.harmj0y.net/blog/activedirectory/trust-abuse/> · <https://www.joeware.net/freetools/tools/adfind/index.htm>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/ropnop/kerbrute> · <https://www.harmj0y.net/blog/activedirectory/kerberoasting-without-cracking/> · <https://www.joeware.net/freetools/tools/adfind/index.htm>

## Test

- **An LDAP directory service that allows unauthorized access to directory data via data-retrieval operations exposes directory entries to a caller without authorization, because the bind succeeds without checking the caller's right to the requested entries.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when an anonymous or low-privilege bind returns no entries or an authorization error and the response differs from the authorized baseline, so directory data was not exposed. The distinguishing check is the entries for the unauthorized bind versus the authorized baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
- **An LDAP bind validated as an authenticate operation proves directory authentication when the bind exchanges credentials and returns a success result.**  
  `high_confidence` · score 0.94 · disproved by: Refuted when a credentialed bind returns the same anonymous listing as the no-credential baseline, so the bind did not authenticate. The distinguishing check is the result code for the credentialed bind versus the baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://www.thehacker.recipes/ad/recon/ldap>
- **An LDAP test verifies LDAP bind exposure by comparing an anonymous bind response against an authenticated bind baseline on the domain controller.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening LDAP service from one that actually discloses directory data without authentication.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **LDAP injection in AD is proved by adding LDAP filter syntax to a search parameter and observing the AD search return all users instead of one.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the filter syntax is escaped and the AD search returns only the expected user, identical to the baseline.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **An LDAP bind is proven to authenticate when the Bind operation exchanges authentication information, so a bind probe is only evidence when it carries credentials and the server answers with a success result rather than an anonymous entry listing.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the credentialed bind returns the same anonymous entry listing as the no-credential baseline and the result code is identical, so the bind does not authenticate The distinguishing check is the result code and entries for the credentialed bind versus the result code and entries for the no-credential baseline bind If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **To decide this case, observe: A host that returns the AD graph, omits the domain naming attributes, and does not answer ADWS is not the domain's directory.**  
  `high_confidence` · score 0.838 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ldap.fp_rule.ldap_directory_shape_without_rootdse_domaindnszones) states the full boundary.
  sources: <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>

## Validation

- **An LDAP bind that supports anonymous authentication lets a caller authenticate without credentials, proven when an anonymous bind succeeds and directory operations proceed, because the server accepts the anonymous mechanism.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when an anonymous bind is rejected or returns an unauthenticated state with no directory access while the named baseline succeeds, so anonymous authentication did not grant access. The distinguishing check is the search result after anonymous bind versus the named baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
- **Each LDAP operation is processed as an atomic action by the server, so a directory modification either completes fully or leaves the directory unchanged and cannot be observed half-applied.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the entry attribute changes while its metadata stays at the baseline value, so the operation was observably half-applied and not atomic The distinguishing check is the attribute state of the modified entry versus the metadata state of the same entry after the identical operation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>

## Fp Rule

- **An LDAP bind that succeeds without credentials and returns directory objects is the DEFAULT Active Directory configuration for every domain, not an authentication bypass; do not file anonymous LDAP read as a vulnerability unless a WRITE, a credentialed, or a control-plane attribute is reachable on the same connection.**  
  `high_confidence` · score 0.89 · disproved by: The same anonymous connection can write to, or reset a credential on, an AD object, can read a credentialed attribute such as unicodePwd or a replication attribute, or can reach the configuration container and modify it - any of which turns default-configuration read into an actual privilege path.
  sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
- **An LDAP bind that returns thousands of AD-shaped objects (CN=, OU=, sAMAccountName, memberOf) from a host that does not advertise domainDnsZones or domainController in its rootDSE is a standalone LDAP server, an export, or a read-only replica, not a domain-joined domain controller.**  
  `high_confidence` · score 0.8465 · disproved by: A rootDSE read against the same host returns domainDnsZones and domainController for the forest, or TCP 9389 answers a NetTCPBinding ADWS request with the same object graph, proving the host is a domain controller holding the writable AD database rather than a replica or an export.
  sources: <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>

## Evidence

- **A convincing observation for this class is: The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass.**  
  `high_confidence` · score 0.854 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration) states the full boundary.
  sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>

## Impact

- **Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.**  
  `high_confidence` · score 0.9015 · disproved by: Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>

## Variant

- **An LDAP signing variant enforces Require Signing on domain controllers so unsigned binds are rejected, because the signing requirement changes the default from allowing unsigned LDAP to requiring signed messages.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when an unsigned bind succeeds with the same result as the signed baseline, so signing was not required on that controller. The distinguishing check is the unsigned bind result versus the signed baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
- **A root DSE variant discloses supported LDAP versions to a caller reading the supportedLDAPVersion attribute, because the directory returns protocol version data before authentication completes.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when an unauthenticated root DSE read returns no supportedLDAPVersion or an error while the authenticated baseline returns it, so the disclosure did not occur. The distinguishing check is the unauthenticated root DSE response versus the authenticated baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
- **A Go authentication routine that does not escape the user name and allows LDAP injection creates an AD LDAP variant where the injected query changes the directory result.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when filter metacharacters return only the literal match entries and match the control, so the injected query did not change the result. The distinguishing check is the entries with metacharacters versus the literal control.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **An attacker who supplies an address containing additional LDAP query elements changes the filter the directory evaluates, because the code fails to neutralize the string used to construct the query.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the metacharacter address returns only the literal match entries and matches the control search, so the additional query elements were not incorporated The distinguishing check is the entries for the metacharacter address versus the entries for the literal control search with the same characters If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **A referral in an LDAP result names another server that holds the requested entries, so following the referral continues the search on the follow-on server instead of ending at the first response.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when no entries are returned after following the referral and the follow-on server returns the same result as stopping at the referral, so the referral does not continue the search The distinguishing check is the entries returned by the follow-on server versus the entries returned when the search stops at the referral response If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>

## False-positive rules

- **Hypothesis:** LDAP answering on a port proves directory disclosure
  - **Invalidated by:** the anonymous bind returned no entries and the authenticated bind returned the directory, so no disclosure occurred without credentials
  - **Rule:** a listening LDAP service is not disclosure; require an anonymous or low-privilege bind to actually return directory entries

- **Hypothesis:** A DN with special characters in it proves LDAP injection
  - **Invalidated by:** both forms resolved to the same entry, so the special characters were treated as data and not as filter syntax
  - **Rule:** special characters in a DN are not injection until the unescaped form resolves a different entry than the escaped control

- **Hypothesis:** LDAP root DSE returned to an anonymous bind proves directory disclosure
  - **Invalidated by:** the anonymous bind returned only the root DSE entry and no user or group objects, so no directory entries were disclosed without credentials
  - **Rule:** a root DSE is a discovery pointer, not directory disclosure; require an anonymous bind to return user or group entries before reporting LDAP disclosure

- **Hypothesis:** SASL EXTERNAL offered on the LDAP endpoint proves authentication bypass is possible
  - **Invalidated by:** the unauthenticated EXTERNAL bind was rejected and only certificate-presenting binds succeeded, so the offered mechanism did not yield access
  - **Rule:** an advertised mechanism is not a bypass; require a bind without the expected proof to actually succeed before reporting LDAP authentication bypass
