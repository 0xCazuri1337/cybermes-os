# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 21 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 102 diff lines
- items: 21 (supported 21), FP rules 6, chains 1, state mature

```diff
--- ldap_enum@current
+++ ldap_enum@new
@@ -15,13 +15,97 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 21 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 21 items, 21 supported, 6 FP rules, 1 chains
+> maturity: **mature**
 
 LDAP returns directory structure to a client, so filter syntax that reaches the query shape turns enumeration into extraction.
 
 **Also called:** ldap enumeration, ldap search, directory tree walk, anonymous ldap, ldap tree
 
+
+## Prerequisites (do not start without these)
+
+- Directory enumeration is only possible where a bind is accepted without integrity protection, because a domain controller configured to enforce LDAP signing rejects SASL binds that do not request signing and rejects simple binds over unencrypted connections, which removes the read primitive before any enumeration question arises.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain controller refuses unsigned and simple binds (LDAP signing set to Require signing, channel binding in use), an enumeration primitive never gets a response body and no chain that depends on a directory read can start; a TLS-only anonymous read that still returns data would disprove that specific claim, not the requirement.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-against-ldap-injection-threats/>
+
+## Recon signals (where to look)
+
+- LDAP channel binding ties the bind to its TLS tunnel; when the directory server does not enforce channel binding or signing, a relayed bind can succeed even though the original transport was encrypted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The relay finding fails when the directory server enforces channel binding or LDAP signing and rejects the relayed bind, or when the bind never traversed the attacker's relay and the original TLS session was used end to end.
+  - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-against-ldap-injection-threats/>
+
+## Techniques (what to change)
+
+- An LDAP SearchRequest whose baseObject is the zero-length DN and whose scope is base is answered by the rootDSE rather than by any naming context, so naming contexts, the server's own DNS host name and functional-level data arrive from a read whose access decision is separate from the anonymous-bind policy, which means the domain suffix can be established on a target before any credential exists.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong when the empty-base base-scope request is refused for the same caller the subtree search accepts - unwillingToPerform, noSuchObject, insufficientAccessRights, or a success whose entry carries no namingContexts attribute - because then the DSE is gated by the same policy as the rest of the directory and no suffix can be learned from the protocol at all. Also wrong to carry the result further than it reaches: the DSE sits outside every naming context, so a DSE that answers proves nothing about whether any entry below it is readable, and a host that answers the DSE while returning an empty subtree is behaving as documented rather than contradicting itself. The two responses have to be reported separately, and an answered DSE on one port says nothing about the other port until the request is repeated there.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4512.html> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/96f7b086-1ca3-4764-9a08-33f8f7a543db> · <https://www.thehacker.recipes/ad/recon/ldap>
+- An extensibleMatch filter component carries a matching-rule OID in place of a comparison operator, so the client is asking the server to evaluate that rule over stored values, and on AD DS the rule 1.2.840.113556.1.4.1941 walks the ancestry chain to the root, which means one subtree SearchRequest over a groups container returns the transitive membership set that a per-level member filter stops short of.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong when the DC rejects or ignores the extended filter - unwillingToPerform, inappropriateMatching, undefinedAttributeType, or a success carrying zero entries against a container known to hold members - because then the transitive set is only reachable one level at a time and this single-query coverage does not exist on that server. Also wrong to read the returned set as an authorization answer: the rule is limited to filters that apply to the DN and it reports ancestry rather than permissions, so a principal in the result is not thereby readable, writable or reachable for anything else. And wrong whenever the recursive expansion was never run, because an empty result from a chain-walk filter has the same shape as an empty result from a group with no members, and only the count comparison distinguishes the unimplemented rule from an uninteresting group.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/4e638665-f466-4597-93c4-12f2ebfabab5> · <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax>
+- LDAP enumeration with anonymous bind exposes the directory tree, revealing group membership and the service accounts worth targeting.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when anonymous bind is disabled and no credential allows a bind, in which case the directory reveals nothing without prior authentication.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
+- LDAP returns directory entries selected by a client-supplied filter, so a permissive base scope lets a client walk the tree and receive attributes without any per-object authorization decision being visible in the protocol.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If an (objectClass=*) subtree query from an unprivileged bind returns no entries, or the server rejects it with an insufficient-access error, then the directory structure is not enumerable through that path.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- This binding ensures that even if an attacker intercepts the encrypted session, they can't hijack or downgrade the connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This binding ensures that even if an attacker intercepts the encrypted session, ”) does not occur under a test that isolates that control.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-against-ldap-injection-threats/>
+- When you enable LDAP signing, both the client and server cryptographically sign their communications.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“When you enable LDAP signing, both the client and server cryptographically sign ”) does not occur under a test that isolates that control.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-against-ldap-injection-threats/>
+
+## Tests
+
+- An anonymous LDAP enumeration finding requires both a successful anonymous bind and a SearchRequest whose filter returns directory entries; a successful bind alone returns no entries and is not enumeration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The enumeration finding fails when the client only completed a bind, when the search returned no entries or only rootDSE metadata, or when the server rejected the search with a size-limit or access-control error.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4511.html> · <https://man7.org/linux/man-pages/man1/ldapsearch.1.html>
+- Anonymous LDAP bind to rootDSE is proved by binding anonymously and receiving rootDSE attributes such as namingContexts and server DNS names.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the anonymous bind is rejected with an LDAP error and no rootDSE attributes are returned, while an authenticated bind with valid credentials succeeds.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- LDAP query enumeration of userPrincipalName and servicePrincipalName is proved by an LDAP search that returns those attributes for domain users.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the LDAP search returns no entries for userPrincipalName or servicePrincipalName and the filter is rejected, so no principal enumeration is exposed.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- The ldeep tool that enumerates essential information like delegations, groups, machines, trusts, users proves LDAP enumeration when the tool returns directory data without manual queries.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when ldeep returns no delegations, groups or users and the result matches the baseline with no tool, so enumeration did not occur. The distinguishing check is the ldeep output versus the baseline.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax> · <https://www.thehacker.recipes/ad/recon/ldap>
+- The paged-results control lets the server choose how many entries one search sequence returns and echoes its own estimate of the whole result set back in the searchResultDone control, so an LDAP subtree walk that reads neither the echoed size nor the cookie stops on a server-chosen cap while looking exactly like a complete walk, and only re-issuing the identical baseObject and filter at a second page size tells the two apart.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong when the two runs agree on entry count AND the searchResultDone on the larger page size carries an empty cookie: no server-side cap applied to that baseObject and filter, the enumeration is complete, and a page size below the cap changes nothing except latency and round trips. Equally wrong to read the echoed size as exact rather than as an estimate, since a server that cannot compute one may send zero and a client that trusts a zero estimate will call a full directory empty. And an unpaged request cut short by sizeLimitExceeded is stopped by a limit the request itself or the site's policy set, which is a different test from the paging cap and has to be recorded as a separate result rather than folded into the same evidence.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc2696.html> · <https://man7.org/linux/man-pages/man1/ldapsearch.1.html>
+
+## Validation bar (how to prove it)
+
+- A more advanced LDAP enumeration carried out with BloodHound proves enumeration when the tool collects the graph that manual queries miss.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when BloodHound collection adds no edges beyond a single manual query and the graph matches the baseline, so advanced enumeration did not occur. The distinguishing check is the collected graph versus the baseline.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax> · <https://www.thehacker.recipes/ad/recon/ldap>
+
+## False-positive rules (when to reject it)
+
+- A high volume of LDAP queries on a domain controller is a capacity signal, not enumeration evidence, unless the filters are unusual.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong for a small forest where any 1644 event is anomalous, since the baseline volume would not make the spike benign.
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-against-ldap-injection-threats/> · <https://www.thehacker.recipes/ad/recon/ldap>
+- A successful anonymous LDAP query is not expected behaviour; discard the enumeration finding when the bind only succeeded with supplied credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong in a forest that permits anonymous binds by policy, where the same query without credentials is the anomaly.
+  - Sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.thehacker.recipes/ad/recon/ldap>
+
+## Variants
+
+- An LDAP enumeration variant collects computer account names from Active Directory, so a PowerShell Get-ADComputer query can enumerate the domain's computer accounts through LDAP.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the query returns no computer accounts and matches the baseline, showing AD enumeration does not list computer accounts.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/>
+- An LDAP enumeration variant lists domain users and groups through LDAP, so ldapsearch queries can enumerate the domain accounts that exist for follow-on targeting.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the LDAP search returns no accounts and matches the nonexistent baseline, showing LDAP enumeration does not list domain users.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- An objectClass wildcard variant of LDAP enumeration returns all objects when the search filter uses objectClass star, because the wildcard matches every object class in the directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the wildcard filter returns only the baseline class objects and matches the nonexistent-class control, so it did not enumerate all objects. The distinguishing check is the wildcard result count versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax>
+- LDAP objectClass enumeration is a variant where LDAP searches on objectClass return directory objects grouped by user, group and computer classes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when LDAP searches on objectClass return no entries and the directory schema rejects the query, so no objectClass enumeration is exposed.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- NetBIOS domain controller discovery via LDAP is a variant where LDAP and DNS lookups for the domain controller reveal NetBIOS name and DC hostnames.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when LDAP and DNS queries for domain controller discovery return no DC hostnames and the NetBIOS name query returns no response.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
 
 ## Rejected before you report
 
```
