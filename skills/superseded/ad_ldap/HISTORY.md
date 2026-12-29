# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 62 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 120 diff lines
- items: 62 (supported 26), FP rules 6, chains 1, state mature

```diff
--- ad_ldap@current
+++ ad_ldap@new
@@ -15,13 +15,115 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-90 · OWASP —
-> evidence: 62 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 62 items, 26 supported, 6 FP rules, 1 chains
+> maturity: **mature**
 
 Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.
 
 **Also called:** ldap, ldap injection, ldap filter injection, null bind, anonymous bind, ldap signing, channel binding
 
+
+## Prerequisites (do not start without these)
+
+- An LDAP-based AD change finding is only testable after object-level directory-service auditing is confirmed on, because without it the pre-change state cannot be recovered.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If directory service object-level auditing was enabled and continuous at the time of the change, and the 4662-class record names the modifying principal, then the audit-trail prerequisite is not the limiting factor and the LDAP finding can be attributed without reconstruction.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- Any domain-joined workstation, even without RSAT and without admin rights, can run full LDAP-backed Active Directory enumeration once Microsoft.ActiveDirectory.Management.dll is imported, so the prerequisite for AD discovery is network reachability to a DC rather than a privileged toolchain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A DC that logs and blocks the underlying LDAP bind/query operations from ordinary user workstations, or an environment where the AD Web Services / LDAP ports are unreachable from user segments, would refute the claim.
+  - Sources: <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
+
+## Techniques (what to change)
+
+- An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- An LDAP query constructed from externally influenced input without neutralizing special elements lets an attacker change the query the directory executes, which is the LDAP injection primitive.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the special-character search returns the same entries as the benign baseline and the entries match the never-matching control shape, so the input was treated as data and did not alter the query The distinguishing check is the entries returned for the special-character search versus the entries returned for the benign baseline search If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- An LDAP search filter is a structured query supplied by the client, so any code path that concatenates unescaped user input into a filter lets the input redefine the query rather than narrow it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If a filter containing ')' and '*' returns the identical entry set as the escaped form, or the server rejects unbalanced filter syntax outright, then filter injection is not reachable on this path.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- Anonymous LDAP bind on a domain controller can expose user accounts, groups, and directory structure without credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Anonymous bind is disabled and returns insufficientAccessRights.
+  - Sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://tryhackme.com/room/adbasicenumeration>
+- LDAP injection occurs when user input is concatenated into an LDAP filter, allowing an attacker to alter query logic and bypass authentication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Input is escaped per RFC 4515 or parameterized queries are used.
+  - Sources: <https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md> · <https://www.kayssel.com/newsletter/issue-30/>
+- Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP ports are filtered or the server requires signing and rejects the query.
+  - Sources: <https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services> · <https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration> · <https://tryhackme.com/room/adbasicenumeration>
+- The LDAPMessage envelope carries the common fields required in every protocol exchange, so the message layer identifies which operation the directory will perform before any entry data is returned.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the malformed message is processed like the well-formed baseline and returns entries, so the protocol operation tag did not decide the action The distinguishing check is the session result for the malformed protocol operation versus the session result for the well-formed baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+
+## Tests
+
+- An LDAP bind is proven to authenticate when the Bind operation exchanges authentication information, so a bind probe is only evidence when it carries credentials and the server answers with a success result rather than an anonymous entry listing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the credentialed bind returns the same anonymous entry listing as the no-credential baseline and the result code is identical, so the bind does not authenticate The distinguishing check is the result code and entries for the credentialed bind versus the result code and entries for the no-credential baseline bind If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- An LDAP bind validated as an authenticate operation proves directory authentication when the bind exchanges credentials and returns a success result.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a credentialed bind returns the same anonymous listing as the no-credential baseline, so the bind did not authenticate. The distinguishing check is the result code for the credentialed bind versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://www.thehacker.recipes/ad/recon/ldap>
+- An LDAP directory service that allows unauthorized access to directory data via data-retrieval operations exposes directory entries to a caller without authorization, because the bind succeeds without checking the caller's right to the requested entries.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an anonymous or low-privilege bind returns no entries or an authorization error and the response differs from the authorized baseline, so directory data was not exposed. The distinguishing check is the entries for the unauthorized bind versus the authorized baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- An LDAP test verifies LDAP bind exposure by comparing an anonymous bind response against an authenticated bind baseline on the domain controller.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a listening LDAP service from one that actually discloses directory data without authentication.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- LDAP injection in AD is proved by adding LDAP filter syntax to a search parameter and observing the AD search return all users instead of one.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the filter syntax is escaped and the AD search returns only the expected user, identical to the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- To decide this case, observe: A host that returns the AD graph, omits the domain naming attributes, and does not answer ADWS is not the domain's directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_ldap.fp_rule.ldap_directory_shape_without_rootdse_domaindnszones) states the full boundary.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+
+## Validation bar (how to prove it)
+
+- An LDAP bind that supports anonymous authentication lets a caller authenticate without credentials, proven when an anonymous bind succeeds and directory operations proceed, because the server accepts the anonymous mechanism.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an anonymous bind is rejected or returns an unauthenticated state with no directory access while the named baseline succeeds, so anonymous authentication did not grant access. The distinguishing check is the search result after anonymous bind versus the named baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- Each LDAP operation is processed as an atomic action by the server, so a directory modification either completes fully or leaves the directory unchanged and cannot be observed half-applied.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the entry attribute changes while its metadata stays at the baseline value, so the operation was observably half-applied and not atomic The distinguishing check is the attribute state of the modified entry versus the metadata state of the same entry after the identical operation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+
+## False-positive rules (when to reject it)
+
+- An LDAP bind that returns thousands of AD-shaped objects (CN=, OU=, sAMAccountName, memberOf) from a host that does not advertise domainDnsZones or domainController in its rootDSE is a standalone LDAP server, an export, or a read-only replica, not a domain-joined domain controller.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A rootDSE read against the same host returns domainDnsZones and domainController for the forest, or TCP 9389 answers a NetTCPBinding ADWS request with the same object graph, proving the host is a domain controller holding the writable AD database rather than a replica or an export.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/> · <https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts>
+- An LDAP bind that succeeds without credentials and returns directory objects is the DEFAULT Active Directory configuration for every domain, not an authentication bypass; do not file anonymous LDAP read as a vulnerability unless a WRITE, a credentialed, or a control-plane attribute is reachable on the same connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The same anonymous connection can write to, or reset a credential on, an AD object, can read a credentialed attribute such as unicodePwd or a replication attribute, or can reach the configuration container and modify it - any of which turns default-configuration read into an actual privilege path.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration) states the full boundary.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
+
+## Impact framing
+
+- Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+
+## Variants
+
+- A Go authentication routine that does not escape the user name and allows LDAP injection creates an AD LDAP variant where the injected query changes the directory result.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when filter metacharacters return only the literal match entries and match the control, so the injected query did not change the result. The distinguishing check is the entries with metacharacters versus the literal control.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- A referral in an LDAP result names another server that holds the requested entries, so following the referral continues the search on the follow-on server instead of ending at the first response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no entries are returned after following the referral and the follow-on server returns the same result as stopping at the referral, so the referral does not continue the search The distinguishing check is the entries returned by the follow-on server versus the entries returned when the search stops at the referral response If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- A root DSE variant discloses supported LDAP versions to a caller reading the supportedLDAPVersion attribute, because the directory returns protocol version data before authentication completes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an unauthenticated root DSE read returns no supportedLDAPVersion or an error while the authenticated baseline returns it, so the disclosure did not occur. The distinguishing check is the unauthenticated root DSE response versus the authenticated baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- An LDAP signing variant enforces Require Signing on domain controllers so unsigned binds are rejected, because the signing requirement changes the default from allowing unsigned LDAP to requiring signed messages.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an unsigned bind succeeds with the same result as the signed baseline, so signing was not required on that controller. The distinguishing check is the unsigned bind result versus the signed baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- An attacker who supplies an address containing additional LDAP query elements changes the filter the directory evaluates, because the code fails to neutralize the string used to construct the query.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the metacharacter address returns only the literal match entries and matches the control search, so the additional query elements were not incorporated The distinguishing check is the entries for the metacharacter address versus the entries for the literal control search with the same characters If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
 
 ## Rejected before you report
 
```

## 2026-12-05 20:56 — 30 diff lines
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

## 2026-12-06 02:14 — 20 diff lines
- items: 63 (supported 45), FP rules 6, chains 1, state mature

```diff
--- ad_ldap@current
+++ ad_ldap@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-90 · OWASP —
-> evidence: 63 items, 32 supported, 6 FP rules, 1 chains
+> evidence: 63 items, 45 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.
@@ -34,7 +34,7 @@
 
 ## Techniques (what to change)
 
-- :  _(merged 5 duplicate row(s))_
+- :  _(merged 18 duplicate row(s))_
   - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch>
 - An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.
```
