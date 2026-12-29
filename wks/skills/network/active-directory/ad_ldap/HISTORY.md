# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 62 (supported 26), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:24 — 30 diff lines
- items: 63 (supported 32), FP rules 6, chains 1, state mature

```diff
--- ad_ldap@current
+++ ad_ldap@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-90 · OWASP —
-> evidence: 62 items, 26 supported, 6 FP rules, 1 chains
+> evidence: 63 items, 32 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.
@@ -34,6 +34,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 5 duplicate row(s))_
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch>
 - An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
@@ -49,6 +51,9 @@
 - LDAP injection occurs when user input is concatenated into an LDAP filter, allowing an attacker to alter query logic and bypass authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** Input is escaped per RFC 4515 or parameterized queries are used.
   - Sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://www.kayssel.com/newsletter/issue-30/>
+- LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
+  - Sources: <https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/configure-ldaps>
 - Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.  _(merged 1 duplicate row(s))_
   - **Disproof:** LDAP ports are filtered or the server requires signing and rejects the query.
   - Sources: <https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services> · <https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration> · <https://tryhackme.com/room/adbasicenumeration>
```

## 2026-12-05 21:46 — 154 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- ad_ldap@current
+++ ad_ldap@new
@@ -15,135 +15,34 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-90 · OWASP —
-> evidence: 63 items, 32 supported, 6 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.
 
 **Also called:** ldap, ldap injection, ldap filter injection, null bind, anonymous bind, ldap signing, channel binding
 
 
-## Prerequisites (do not start without these)
-
-- An LDAP-based AD change finding is only testable after object-level directory-service auditing is confirmed on, because without it the pre-change state cannot be recovered.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If directory service object-level auditing was enabled and continuous at the time of the change, and the 4662-class record names the modifying principal, then the audit-trail prerequisite is not the limiting factor and the LDAP finding can be attributed without reconstruction.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
-- Any domain-joined workstation, even without RSAT and without admin rights, can run full LDAP-backed Active Directory enumeration once Microsoft.ActiveDirectory.Management.dll is imported, so the prerequisite for AD discovery is network reachability to a DC rather than a privileged toolchain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A DC that logs and blocks the underlying LDAP bind/query operations from ordinary user workstations, or an environment where the AD Web Services / LDAP ports are unreachable from user segments, would refute the claim.
-  - Sources: <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
-
 ## Techniques (what to change)
 
-- :  _(merged 5 duplicate row(s))_
+- Anonymous LDAP Bind: Enumerate AD domain information via unauthenticated LDAP queries  _(merged 1 duplicate row(s))_
+  - **Disproof:** Anonymous bind disabled (dsHeuristics), LDAP restricted to authenticated users only
+  - Sources: <https://github.com/cddmp/enum4linux-ng> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch>
+- LDAP Paged Results Enumeration: Bypass MaxPageSize limits to enumerate entire domain via paged searches  _(merged 1 duplicate row(s))_
+  - **Disproof:** High-volume LDAP queries monitored, search scope restricted via ACLs
+  - Sources: <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/joeware/adfind> · <https://github.com/ropnop/windapsearch>
+- LDAP SASL Bind with Kerberos (GSSAPI): Authenticate via Kerberos tickets over LDAP for pass-the-ticket  _(merged 1 duplicate row(s))_
+  - **Disproof:** SASL bind anomalies monitored, Kerberos delegation restricted, PAC validation enforced
   - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch>
-- An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- An LDAP query constructed from externally influenced input without neutralizing special elements lets an attacker change the query the directory executes, which is the LDAP injection primitive.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the special-character search returns the same entries as the benign baseline and the entries match the never-matching control shape, so the input was treated as data and did not alter the query The distinguishing check is the entries returned for the special-character search versus the entries returned for the benign baseline search If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- An LDAP search filter is a structured query supplied by the client, so any code path that concatenates unescaped user input into a filter lets the input redefine the query rather than narrow it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a filter containing ')' and '*' returns the identical entry set as the escaped form, or the server rejects unbalanced filter syntax outright, then filter injection is not reachable on this path.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- Anonymous LDAP bind on a domain controller can expose user accounts, groups, and directory structure without credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Anonymous bind is disabled and returns insufficientAccessRights.
-  - Sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://tryhackme.com/room/adbasicenumeration>
-- LDAP injection occurs when user input is concatenated into an LDAP filter, allowing an attacker to alter query logic and bypass authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Input is escaped per RFC 4515 or parameterized queries are used.
-  - Sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://www.kayssel.com/newsletter/issue-30/>
+- LDAP Sensitive Attribute Enumeration: Extract sensitive attributes (unicodePwd, userPassword, supplementalCredentials, msDS-KeyCredentialLink)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Replicating Directory Changes restricted, sensitive attribute reads monitored, tiered admin model implemented
+  - Sources: <https://adsecurity.org/?p=1729> · <https://github.com/MichaelGrafnetter/DSInternals> · <https://github.com/fortra/impacket/blob/master/examples/secretsdump.py>
 - LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)  _(merged 1 duplicate row(s))_
   - **Disproof:** LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
   - Sources: <https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/configure-ldaps>
-- Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.  _(merged 1 duplicate row(s))_
-  - **Disproof:** LDAP ports are filtered or the server requires signing and rejects the query.
-  - Sources: <https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services> · <https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration> · <https://tryhackme.com/room/adbasicenumeration>
-- The LDAPMessage envelope carries the common fields required in every protocol exchange, so the message layer identifies which operation the directory will perform before any entry data is returned.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the malformed message is processed like the well-formed baseline and returns entries, so the protocol operation tag did not decide the action The distinguishing check is the session result for the malformed protocol operation versus the session result for the well-formed baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-
-## Tests
-
-- An LDAP bind is proven to authenticate when the Bind operation exchanges authentication information, so a bind probe is only evidence when it carries credentials and the server answers with a success result rather than an anonymous entry listing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the credentialed bind returns the same anonymous entry listing as the no-credential baseline and the result code is identical, so the bind does not authenticate The distinguishing check is the result code and entries for the credentialed bind versus the result code and entries for the no-credential baseline bind If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- An LDAP bind validated as an authenticate operation proves directory authentication when the bind exchanges credentials and returns a success result.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a credentialed bind returns the same anonymous listing as the no-credential baseline, so the bind did not authenticate. The distinguishing check is the result code for the credentialed bind versus the baseline.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://www.thehacker.recipes/ad/recon/ldap>
-- An LDAP directory service that allows unauthorized access to directory data via data-retrieval operations exposes directory entries to a caller without authorization, because the bind succeeds without checking the caller's right to the requested entries.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an anonymous or low-privilege bind returns no entries or an authorization error and the response differs from the authorized baseline, so directory data was not exposed. The distinguishing check is the entries for the unauthorized bind versus the authorized baseline.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
-- An LDAP test verifies LDAP bind exposure by comparing an anonymous bind response against an authenticated bind baseline on the domain controller.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening LDAP service from one that actually discloses directory data without authentication.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- LDAP injection in AD is proved by adding LDAP filter syntax to a search parameter and observing the AD search return all users instead of one.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the filter syntax is escaped and the AD search returns only the expected user, identical to the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- To decide this case, observe: A host that returns the AD graph, omits the domain naming attributes, and does not answer ADWS is not the domain's directory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ldap.fp_rule.ldap_directory_shape_without_rootdse_domaindnszones) states the full boundary.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-
-## Validation bar (how to prove it)
-
-- An LDAP bind that supports anonymous authentication lets a caller authenticate without credentials, proven when an anonymous bind succeeds and directory operations proceed, because the server accepts the anonymous mechanism.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an anonymous bind is rejected or returns an unauthenticated state with no directory access while the named baseline succeeds, so anonymous authentication did not grant access. The distinguishing check is the search result after anonymous bind versus the named baseline.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
-- Each LDAP operation is processed as an atomic action by the server, so a directory modification either completes fully or leaves the directory unchanged and cannot be observed half-applied.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the entry attribute changes while its metadata stays at the baseline value, so the operation was observably half-applied and not atomic The distinguishing check is the attribute state of the modified entry versus the metadata state of the same entry after the identical operation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-
-## False-positive rules (when to reject it)
-
-- An LDAP bind that returns thousands of AD-shaped objects (CN=, OU=, sAMAccountName, memberOf) from a host that does not advertise domainDnsZones or domainController in its rootDSE is a standalone LDAP server, an export, or a read-only replica, not a domain-joined domain controller.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A rootDSE read against the same host returns domainDnsZones and domainController for the forest, or TCP 9389 answers a NetTCPBinding ADWS request with the same object graph, proving the host is a domain controller holding the writable AD database rather than a replica or an export.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
-- An LDAP bind that succeeds without credentials and returns directory objects is the DEFAULT Active Directory configuration for every domain, not an authentication bypass; do not file anonymous LDAP read as a vulnerability unless a WRITE, a credentialed, or a control-plane attribute is reachable on the same connection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The same anonymous connection can write to, or reset a credential on, an AD object, can read a credentialed attribute such as unicodePwd or a replication attribute, or can reach the configuration container and modify it - any of which turns default-configuration read into an actual privilege path.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration) states the full boundary.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
-
-## Impact framing
-
-- Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
-
-## Variants
-
-- A Go authentication routine that does not escape the user name and allows LDAP injection creates an AD LDAP variant where the injected query changes the directory result.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when filter metacharacters return only the literal match entries and match the control, so the injected query did not change the result. The distinguishing check is the entries with metacharacters versus the literal control.
... (truncated)
```

## 2026-12-06 00:31 — 75 diff lines
- items: 19 (supported 19), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- ad_ldap@current
+++ ad_ldap@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-90 · OWASP —
-> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 19 items, 19 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.
 
@@ -25,9 +25,21 @@
 
 ## Techniques (what to change)
 
+- AD CS (Certificate Services) enumeration via LDAP reveals certificate templates, CAs, and ESC vulnerabilities  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/GhostPack/Certify> · <https://github.com/dirkjanm/PKINITtools>
 - Anonymous LDAP Bind: Enumerate AD domain information via unauthenticated LDAP queries  _(merged 1 duplicate row(s))_
   - **Disproof:** Anonymous bind disabled (dsHeuristics), LDAP restricted to authenticated users only
   - Sources: <https://github.com/cddmp/enum4linux-ng> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch>
+- Anonymous LDAP bind enables unauthenticated enumeration of Active Directory objects and attributes  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch>
+- Computer account enumeration via LDAP reveals machine accounts, OS versions, last logon, and potential RBCD targets  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/dirkjanm/ldapdomaindump>
+- LDAP Channel Binding Token (CBT) prevents credential forwarding and NTLM relay over LDAPS  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/zyn3rgy/LdapRelayScan>
 - LDAP Paged Results Enumeration: Bypass MaxPageSize limits to enumerate entire domain via paged searches  _(merged 1 duplicate row(s))_
   - **Disproof:** High-volume LDAP queries monitored, search scope restricted via ACLs
   - Sources: <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/joeware/adfind> · <https://github.com/ropnop/windapsearch>
@@ -37,12 +49,39 @@
 - LDAP Sensitive Attribute Enumeration: Extract sensitive attributes (unicodePwd, userPassword, supplementalCredentials, msDS-KeyCredentialLink)  _(merged 1 duplicate row(s))_
   - **Disproof:** Replicating Directory Changes restricted, sensitive attribute reads monitored, tiered admin model implemented
   - Sources: <https://adsecurity.org/?p=1729> · <https://github.com/MichaelGrafnetter/DSInternals> · <https://github.com/fortra/impacket/blob/master/examples/secretsdump.py>
+- LDAP enumeration of DNS zones and records reveals internal network topology, hosts, and potential takeover targets  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/fwaeytens/dnsenum>
+- LDAP enumeration of Group Policy Objects (GPOs) reveals applied policies, scripts, and misconfigurations  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/fdgc/GPOZa>
+- LDAP enumeration of trust relationships reveals inter-forest/domain trusts, trust direction, and trust attributes for abuse  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/trusts/trust-management>
+- LDAP injection in web applications allows unauthorized directory queries and modifications  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/ANSSI-FR/LDAPInjector> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.protocols.ldapconnection> · <https://owasp.org/www-community/attacks/LDAP_Injection>
+- LDAP pagination (Simple Paged Results) bypasses size limits for large directory enumeration  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://ldap3.readthedocs.io/en/latest/searches.html#paged-search> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-policies>
+- LDAP passback attack captures NTLM hashes via malicious LDAP referrals from compromised printers/NAS  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fox-it/ldap-passback> · <https://github.com/lgandx/Responder>
+- LDAP schema enumeration reveals custom attributes, classes, and potential sensitive data extensions  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ldp> · <https://learn.microsoft.com/en-us/windows/win32/adschema/attributes-all>
+- LDAP signing requirements and enforcement prevents NTLM relay and anonymous enumeration  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/zyn3rgy/LdapRelayScan>
 - LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)  _(merged 1 duplicate row(s))_
   - **Disproof:** LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
   - Sources: <https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/configure-ldaps>
 - Simple LDAP Bind Credential Testing: Validate credentials via LDAP simple bind for password spraying  _(merged 1 duplicate row(s))_
   - **Disproof:** LDAPS enforced, account lockout policies active, MFA enabled, bind failures monitored
   - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/dafthack/ldap-password-spray> · <https://github.com/ropnop/kerbrute>
+- User account enumeration via LDAP reveals admin accounts, service accounts, password policies, and Kerberoastable SPNs  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
+  - Sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/ropnop/kerbrute>
 
 
 ## Hunt procedure
```
