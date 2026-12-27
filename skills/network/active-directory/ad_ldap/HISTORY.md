# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 27 (supported 27), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 117 diff lines
- items: 27 (supported 27), FP rules 6, chains 1, state mature

```diff
--- ad_ldap@current
+++ ad_ldap@new
@@ -2,7 +2,7 @@
 id: "ad_ldap-hunting"
 name: "LDAP as an Attack Surface"
 class_id: "ad_ldap"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting LDAP as an Attack Surface in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -165,3 +165,105 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/ad_ldap/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_ldap`
+
+
+## Purpose & Scope
+
+Hunting skill for **LDAP as an Attack Surface** (class `ad_ldap`, surface `ad`, CWE CWE-90, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 27 curated items (27 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+- An LDAP-based AD change finding is only testable after object-level directory-service auditing is confirmed on, because without it the pre-change state cannot be recovered.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If directory service object-level auditing was enabled and continuous at the time of the change, and the 4662-class record names the modifying principal, then the audit-trail prerequisite is not the limiting factor and the LDAP finding can be attributed without reconstruction.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- Any domain-joined workstation, even without RSAT and without admin rights, can run full LDAP-backed Active Directory enumeration once Microsoft.ActiveDirectory.Management.dll is imported, so the prerequisite for AD discovery is network reachability to a DC rather than a privileged toolchain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A DC that logs and blocks the underlying LDAP bind/query operations from ordinary user workstations, or an environment where the AD Web Services / LDAP ports are unreachable from user segments, would refute the claim.
+  - Sources: <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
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
+- LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
+  - Sources: <https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/configure-ldaps>
+- Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP ports are filtered or the server requires signing and rejects the query.
+  - Sources: <https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services> · <https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration> · <https://tryhackme.com/room/adbasicenumeration>
+- The LDAPMessage envelope carries the common fields required in every protocol exchange, so the message layer identifies which operation the directory will perform before any entry data is returned.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the malformed message is processed like the well-formed baseline and returns entries, so the protocol operation tag did not decide the action The distinguishing check is the session result for the malformed protocol operation versus the session result for the well-formed baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration) states the full boundary.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md>
+
+
+## Validation & False-Positive Rejection
+
+- An LDAP bind that supports anonymous authentication lets a caller authenticate without credentials, proven when an anonymous bind succeeds and directory operations proceed, because the server accepts the anonymous mechanism.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an anonymous bind is rejected or returns an unauthenticated state with no directory access while the named baseline succeeds, so anonymous authentication did not grant access. The distinguishing check is the search result after anonymous bind versus the named baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4513.html> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- Each LDAP operation is processed as an atomic action by the server, so a directory modification either completes fully or leaves the directory unchanged and cannot be observed half-applied.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the entry attribute changes while its metadata stays at the baseline value, so the operation was observably half-applied and not atomic The distinguishing check is the attribute state of the modified entry versus the metadata state of the same entry after the identical operation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **LDAP answering on a port proves directory disclosure** — killed by: the anonymous bind returned no entries and the authenticated bind returned the directory, so no disclosure occurred without credentials
+- **A DN with special characters in it proves LDAP injection** — killed by: both forms resolved to the same entry, so the special characters were treated as data and not as filter syntax
+- **LDAP root DSE returned to an anonymous bind proves directory disclosure** — killed by: the anonymous bind returned only the root DSE entry and no user or group objects, so no directory entries were disclosed without credentials
+- **SASL EXTERNAL offered on the LDAP endpoint proves authentication bypass is possible** — killed by: the unauthenticated EXTERNAL bind was rejected and only certificate-presenting binds succeeded, so the offered mechanism did not yield access
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-90
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
