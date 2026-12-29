# Methodology — LDAP as an Attack Surface

> Derived from 45 verified items. Regenerate with `python -m wks.methodgen --class ad_ldap --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.

**References.** CWE-90

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**Any domain-joined workstation, even without RSAT and without admin rights, can run full LDAP-backed Active Directory enumeration once Microsoft.ActiveDirectory.Management.dll is imported, so the prerequisite for AD discovery is network reachability to a DC rather than a privileged toolchain.**

Absence of RSAT or admin tooling on an endpoint proves nothing, because the enumeration capability arrives as a stock Windows DLL that any domain-joined user can import. A hunter should therefore baseline directory read volume per workstation on the DC side rather than searching for tool presence on hosts, and should treat the AD Web Services and LDAP ports being reachable from a user segment as the condition that decides whether this prerequisite is met. The claim is falsified when a DC blocks or sharply limits ordinary-workstation LDAP directory reads, since then the reachability condition alone would not be sufficient.

- *Disproof:* A DC that logs and blocks the underlying LDAP bind/query operations from ordinary user workstations, or an environment where the AD Web Services / LDAP ports are unreachable from user segments, would refute the claim.
- *Evidence:* high_confidence — [horizon3.ai](https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/); [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md)

**An LDAP-based AD change finding is only testable after object-level directory-service auditing is confirmed on, because without it the pre-change state cannot be recovered.**

LDAP is the write and read path for nearly every AD object change, but the objects it exposes are numerous and many are readable by ordinary accounts, so the LDAP channel alone never tells you whether a change was legitimate. Before testing any LDAP-write hypothesis (attribute change, GPC link, msDS-* flag), confirm that object-level directory service auditing is enabled on the DC. If it was off at the time of the suspected change, the directory log holds no record of who changed what, and the only recoverable evidence is the GPC/GPT state in SYSVOL plus Group Policy History on endpoints. A tester who jumps straight to 'LDAP write succeeded' without the audit trail is asserting intent from a state change alone, which is the classic false-positive generator for this class.

- *Disproof:* If directory service object-level auditing was enabled and continuous at the time of the change, and the 4662-class record names the modifying principal, then the audit-trail prerequisite is not the limiting factor and the LDAP finding can be attributed without reconstruction.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-ldap); [securelist.com](https://securelist.com/tr/payload-ransomware-via-group-policy/121335/)

## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**An LDAP enumeration technique compares rootDSE bind responses against a baseline directory to verify Active Directory object disclosure.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the LDAP rootDSE and compare the bind response against a baseline directory with no Active Directory objects; verify enumeration only when the response discloses the domain controller naming context. Replay the probe to confirm.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates LDAP protocol support from actual Active Directory enumeration disclosure.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4511.html)

**The LDAPMessage envelope carries the common fields required in every protocol exchange, so the message layer identifies which operation the directory will perform before any entry data is returned.**

The envelope is the mechanism, because the operation tag decides the directory action before entries are evaluated. Test procedure: record the reference responses for a benign search as the baseline, then send a malformed message with an unrecognizable protocol operation tag and compare the session result against the baseline and against a well-formed request as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when the malformed message is processed like the well-formed baseline and returns entries, so the protocol operation tag did not decide the action The distinguishing check is the session result for the malformed protocol operation versus the session result for the well-formed baseline request If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/90.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4511.html)

**An LDAP query constructed from externally influenced input without neutralizing special elements lets an attacker change the query the directory executes, which is the LDAP injection primitive.**

Unneutralized input reaching the filter is the mechanism, because the client-supplied string becomes directory query syntax. Test procedure: record the directory entries returned for a benign search attribute as the baseline, then submit the same search with special filter characters included in the attribute and compare the returned entries against the baseline and against a search with a never-matching attribute as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when the special-character search returns the same entries as the benign baseline and the entries match the never-matching control shape, so the input was treated as data and did not alter the query The distinguishing check is the entries returned for the special-character search versus the entries returned for the benign baseline search If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/90.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4511.html)

**An LDAP search filter is a structured query supplied by the client, so any code path that concatenates unescaped user input into a filter lets the input redefine the query rather than narrow it.**

The LDAP filter is not a value the server looks up — it is the predicate that decides which entries match, and RFC 4511 defines it as a full expression language with and/or/not and comparison matchers. That means the escaping requirements are structural, not cosmetic: an unescaped ')' closes the component the application intended to be a literal, and everything after it is parsed as further filter structure. The test is a differential one — submit a value containing ')' and '*' and compare the entry set returned against the set returned by the same query with those characters escaped. If the response changes shape rather than failing, the filter is being built by concatenation. Related but distinct: unsigned LDAP binds let a response be forged rather than a query be widened, and the two remediations (escaping, and authenticated+integrity-protected binds) do not substitute for each other.

- *Disproof:* If a filter containing ')' and '*' returns the identical entry set as the escaped form, or the server rejects unbalanced filter syntax outright, then filter injection is not reachable on this path.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/90.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4511.html)

**LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)**

LDAPS bypass chain: (1) LDAPS (port 636) uses TLS over LDAP, (2) Weak TLS config: self-signed cert, TLS 1.0/1.1, weak ciphers, no cert validation, (3) Attacker MITMs LDAPS: strip TLS (downgrade to 389), present fake cert, (4) StartTLS on 389: negotiate TLS on plaintext port, (5) Tools: ldapsearch -Z (StartTLS), mitmproxy, custom TLS strip, (6) Impact: Credential interception, MITM on LDAP auth, (7) Real-world: Many ADs still allow LDAP 389 + StartTLS, weak LDAPS config, (8) Prevention: Enforce LDAPS only, disable LDAP 389, require client cert validation, TLS 1.2+.

- *Disproof:* LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
- *Evidence:* high_confidence — [blog.fox-it.com](https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-channel-binding-token)

**Nmap LDAP scripts enumerate naming contexts, users, and groups from a domain controller on ports 389 and 636.**

Run nmap -n -sV --script 'ldap* and not brute' -p 389 DC_IP to extract LDAP root DSE and naming contexts. Follow up with ldapsearch -x -H ldap://DC -b 'DC=domain,DC=local' '(objectclass=*)' to dump the directory. Authenticated binds provide full user and group enumeration.

- *Disproof:* LDAP ports are filtered or the server requires signing and rejects the query.
- *Evidence:* high_confidence — [h3ll-ka1ser.gitbook.io](https://h3ll-ka1ser.gitbook.io/boot2root/active-directory-penetration-testing/enumeration/no-credentials/ldap-enumeration); [hoop.dev](https://hoop.dev/blog/ldap-with-nmap-finding-and-enumerating-directory-services); [tryhackme.com](https://tryhackme.com/room/adbasicenumeration)

**Anonymous LDAP bind on a domain controller can expose user accounts, groups, and directory structure without credentials.**

Some LDAP servers allow anonymous read queries. Test with ldapsearch -x -H ldap://DC -s base. If successful, enumerate users with (objectClass=person) and groups with (objectClass=group). Anonymous bind is a common misconfiguration that leaks the entire directory.

- *Disproof:* Anonymous bind is disabled and returns insufficientAccessRights.
- *Evidence:* high_confidence — [github.com](https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md); [tryhackme.com](https://tryhackme.com/room/adbasicenumeration)

**LDAP injection occurs when user input is concatenated into an LDAP filter, allowing an attacker to alter query logic and bypass authentication.**

Applications building LDAP filters from user input (e.g., (&(uid=INPUT)(password=INPUT))) are vulnerable. Injecting * or )(uid=*))(& can bypass filters. Special characters like *, (, ), |, & manipulate filter logic similarly to SQL injection but against directory queries.

- *Disproof:* Input is escaped per RFC 4515 or parameterized queries are used.
- *Evidence:* high_confidence — [github.com](https://github.com/sachinn403/HTB-CPTS-Notes/blob/main/2-initial-access-and-exploitation/attacking-common-applications/7.-miscellaneous-applications/24.attacking-ldap.md); [kayssel.com](https://www.kayssel.com/newsletter/issue-30/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1558/003/); [github.com](https://github.com/ropnop/windapsearch); [ldapwiki.com](https://ldapwiki.com/wiki/SASL%20GSSAPI)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/BloodHoundAD/SharpHound); [specterops.io](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/cddmp/enum4linux-ng); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/0f6e31a3-c95d-4d56-9cb8-9b47d2e4e4e5)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/ropnop/windapsearch); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/anonymous-ldap-operations-in-active-directory)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/dirkjanm/ldapdomaindump); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/secure-service-accounts)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/fwaeytens/dnsenum); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-scavenging)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/BloodHoundAD/SharpHound); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/secure-script-execution)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [adsecurity.org](https://adsecurity.org/?p=1729); [github.com](https://github.com/fortra/impacket/blob/master/examples/secretsdump.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/topotam/PetitPotam); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [blackhat.com](https://www.blackhat.com/docs/us-15/materials/us-15-Michaud-LDAP-Injection-Exploitation-And-Defense.pdf); [github.com](https://github.com/ANSSI-FR/LDAPInjector); [learn.microsoft.com](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.protocols.ldapconnection)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/ropnop/windapsearch); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm); [ldap3.readthedocs.io](https://ldap3.readthedocs.io/en/latest/searches.html#paged-search)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/lgandx/Responder); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/securing-devices)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/topotam/PetitPotam); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/custom-attributes-and-the-schema/); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/18d8fbe8-a9d6-4f49-9d0c-062f4a7337e6)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/BloodHoundAD/SharpHound); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/trust-abuse/); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [github.com](https://github.com/ropnop/kerbrute); [harmj0y.net](https://www.harmj0y.net/blog/activedirectory/kerberoasting-without-cracking/); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm)

## 3. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**An LDAP bind that supports anonymous authentication lets a caller authenticate without credentials, proven when an anonymous bind succeeds and directory operations proceed, because the server accepts the anonymous mechanism.**

Test procedure: record the bind result for a named bind with credentials as the baseline, then attempt an anonymous bind and compare the bind result and subsequent search results against the baseline and against a bind with wrong credentials as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A successful anonymous bind that then permits directory searches shows anonymous authentication was accepted.

- *Disproof:* Refuted when an anonymous bind is rejected or returns an unauthenticated state with no directory access while the named baseline succeeds, so anonymous authentication did not grant access. The distinguishing check is the search result after anonymous bind versus the named baseline.
- *Evidence:* high_confidence — [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4513.html); [trustedsec.com](https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing)

**Each LDAP operation is processed as an atomic action by the server, so a directory modification either completes fully or leaves the directory unchanged and cannot be observed half-applied.**

Atomic operation semantics are the validation point, because a partially applied state would contradict the protocol contract. Test procedure: record the directory state of a test entry as the baseline, then perform a benign modification through the LDAP modify operation and compare the resulting entry state against the baseline and against an unmodified entry as the control, checking that both the attribute and its metadata move together. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

- *Disproof:* Refuted when the entry attribute changes while its metadata stays at the baseline value, so the operation was observably half-applied and not atomic The distinguishing check is the attribute state of the modified entry versus the metadata state of the same entry after the identical operation If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/90.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4511.html)

## 4. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**An LDAP bind that succeeds without credentials and returns directory objects is the DEFAULT Active Directory configuration for every domain, not an authentication bypass; do not file anonymous LDAP read as a vulnerability unless a WRITE, a credentialed, or a control-plane attribute is reachable on the same connection.**

The observable that triggers this false positive is an LDAP bind that succeeds without credentials and returns directory objects, filed as an authentication bypass. Anonymous read is how every Active Directory domain is configured out of the box - the directory is built to answer authenticated and unauthenticated readers differently depending on ACL, and default ACLs permit broad read - so the observation reproduces the shipped configuration rather than deviating from it. What turns default-configuration read into an actual finding is the same connection reaching something stronger: write access to an object, a credentialed attribute such as unicodePwd or a replication attribute, or the configuration container. This rule rejects the anonymous bind as a bypass claim and redirects the check to those attributes, which is where the finding actually lives.

- *Disproof:* The same anonymous connection can write to, or reset a credential on, an AD object, can read a credentialed attribute such as unicodePwd or a replication attribute, or can reach the configuration container and modify it - any of which turns default-configuration read into an actual privilege path.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/using-dsacls-to-check-ad-object-permissions.md); [redcanary.com](https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4513.html)

**An LDAP bind that returns thousands of AD-shaped objects (CN=, OU=, sAMAccountName, memberOf) from a host that does not advertise domainDnsZones or domainController in its rootDSE is a standalone LDAP server, an export, or a read-only replica, not a domain-joined domain controller.**

The observation that triggers this false positive is a directory dump that returns a large, plausible Active Directory object graph from a host an operator assumed was just another LDAP listener on the network. Only a domain controller holds the AD database: a domain is a collection of networked computers that share a common database managed by a central authority, known as a domain controller. A host that answers 389 with AD-shaped content but has no rootDSE attributes naming the domain (domainDnsZones, domainController, configurationNamingContext) is therefore serving a copy, a restored backup, or a third-party directory that merely uses AD-like schemas. There is a second, related shape: ADWS (Active Directory Web Services) on TCP 9389 relays wrapped LDAP queries to the LDAP server located on the same domain controller, so enumeration can succeed against a DC while LDAP itself looks quiet on the wire. The benign explanation for both is that the tool picked a non-DC or used an indirect path. The distinguishing test is a second probe against the SAME host: read the rootDSE for domainDnsZones and domainController, then probe TCP 9389 for ADWS. A host that returns the AD graph, omits the domain naming attributes, and does not answer ADWS is not the domain's directory. Only when all three agree (graph present, domain naming attributes present, ADWS answering on the same host) is the observation a real DC exposure.

- *Disproof:* A rootDSE read against the same host returns domainDnsZones and domainController for the forest, or TCP 9389 answers a NetTCPBinding ADWS request with the same object graph, proving the host is a domain controller holding the writable AD database rather than a replica or an export.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2024/02/08/soaphound-open-source-collect-active-directory-data-adws/); [proofpoint.com](https://www.proofpoint.com/us/blog/email-and-cloud-threats/identity-protection-risks-of-domains-and-trusts)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 5. Impact

_What is actually demonstrable, and what to stop claiming._

**Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.**

State the impact precisely, because it is what justifies the severity. TrustedSec is explicit on the defaults: by default AD does not require LDAP communication to be signed, which makes it vulnerable to hacking, and the channel binding option that would stop the relay sits at its default value. They describe the attacker position directly - placing themselves between the system or application performing an authentication request and AD in an attempt to intercept, modify, and forward the request to obtain a valid authentication ticket - and note these attacks occur under the guise of a normal, legitimate user, which is what makes them hard to spot. Two operational corollaries for the report. First, channel binding is only effective when used with LDAPS, as standard LDAP on port 389 does not operate over SSL/TLS, so a plaintext-port path is unmitigated by design rather than by oversight. Second, the defender's observable is specific and named: monitor Event ID 2889 on domain controllers for signing requests after enabling LDAP diagnostics, and Event IDs 3074 and 3075 for channel binding, with 3075 identifying a client that did not provide Channel Binding Information. Those events include a source IP address that can be used to track down the offending system, which is what turns the impact claim into an actionable detection.

- *Disproof:* Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.
- *Evidence:* high_confidence — [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances); [trustedsec.com](https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing)

## Coverage gap

These stages have no verified evidence and are therefore absent above: Reconnaissance signals, Known bypasses, Chaining.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
