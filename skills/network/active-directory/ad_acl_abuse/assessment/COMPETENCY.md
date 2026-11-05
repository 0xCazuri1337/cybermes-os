# Methodology — Active Directory ACL Abuse

> Derived from 33 verified items. Regenerate with `python -m wks.methodgen --class ad_acl_abuse --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.

**References.** CWE-269

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**No ACL abuse claim is valid until effective permissions are checked, because a listed entry can be overridden by a later deny or a second control.**

Mechanism: the system checks DACL entries in order and denies access when no entry allows it, so listing presence does not equal effective access. The prerequisite computes effective rights for the test account before replaying any access attempt. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the effective permission computation shows the test account is denied despite a listed entry; then the ACL does not grant the claimed access.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.**

Mechanism: built-in commands change DACLs and ownership, producing a burst of permission changes followed by access from the newly privileged account. The signal correlates the modification with the subsequent access. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)

**A CI runner able to reach arbitrary network destinations will hand its inherited credentials to whatever a build step contacts, so build-time egress restriction is an access-control boundary rather than a hardening nicety.**

CI jobs routinely start with credentials already in their environment: cloud keys, package publish tokens, signing keys. If a malicious build step can open a connection to an arbitrary destination, those credentials leave with the request and no further exfiltration route is needed. Denying the small set of destinations a build has no business reaching is therefore a real control, and the question for a reviewer is which destinations a given pipeline still permits. The determination is made per pipeline, not from a tool's defaults.

- *Disproof:* If the runner holds no credentials in its environment, or already denies all non-essential egress, reachability does not translate into credential exposure.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html); [docs.github.com](https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.**

Mechanism: each access control entry in the DACL grants or denies rights to a named account, and the system checks entries in order at access time. The hunter reads the DACL, identifies entries granting powerful rights, and attempts to exercise each right as the named account. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control)

**Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.**

Mechanism: user rights attach to groups, and membership is inherited by every account in the group. The hunter enumerates group membership, identifies groups holding powerful rights, and verifies the right by attempting the operation as a member. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)

**An ACL inheritance technique verifies WriteDacl abuse by comparing the ACE inheritance response against a baseline container with no writable DACL.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the container DACL and compare the WriteDacl ACE against a baseline with no writable DACL; verify only when inheritance applies the ACE to child objects. Replay the probe and compare the baseline.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an ACE definition from actual ACL abuse through inheritance.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/dacl/)

**An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.**

This is a privilege-escalation primitive, not a data leak. Because access control is itself an object whose access is controlled by the DACL, granting a principal the right to modify the DACL (or to take ownership, which lets you then rewrite it) means the principal can grant itself any right it likes. On a domain object that governs replication or password reset, that is domain compromise. The enumeration approach: for each interesting object, read the access control entries and ask not 'can I write this object' but 'can I rewrite this object's permissions' — the two are different rights and only the second compounds. The Windows utilities that expose this are the same ones an adversary would use (icacls, cacls, takeown), which is useful for validation: confirm with the built-in tool rather than by asserting the permission model from the DACL dump alone.

- *Disproof:* If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control)

**The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval.**

posed is to place a canary GPP password belonging to a user object that should never be used, and to monitor any authentication by that object. 

 Mitigation is simple and carries no operational cost: remove all GPP passwords and apply patch 2962486. 

 AD CS compromise 

 AD CS implements Microsoft’s public key infrastructure. A misconfigured certificate template opens a direct escalation route. The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval. Any user object can then request a certificate on behalf of a privileged object and authenticate as it. 

 The resulting certificate remains valid even if the impersonated object changes its password. It is invalidated only by expiry or revocation, and revocation is not systematically performed during incident response. Twelve other vulnerable configurations, ESC2 through ESC13, exist and are not

- *Disproof:* Refuted when any one of the four ESC1 conditions is absent - enrolment is restricted to privileged objects, the EKU does not enable client authentication, the requester cannot supply a SAN, or manager approval is required. Settle it by inspecting the template flags and attempting an enrollment as a low-privileged user; if the request is denied when the four conditions are not all met, the ESC1 abuse does not hold.
- *Evidence:* high_confidence — [blog.marcfredericgomez.com](https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**Predictable object identifiers are what make an access-control flaw reachable at scale, so enumeration of the id space is part of the test rather than an optimisation.**

HackTricks reference: IDOR - testing guidance

- *Disproof:* Refuted when identifiers are non-sequential, non-guessable, and still authorised server-side: an unauthorised 200 that returns another user's object is the only evidence, not a low entropy id.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/access-control/idor); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md)

**Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.**

odules can be considered prerequisites for successful completion of this module: 
 
 Introduction to Networking 
 Linux Fundamentals 
 Active Directory LDAP 
 Active Directory PowerView 
 
 
 
 
 BloodHound Overview 
 
 Active Directory Access Management 
 Access management in Active Directory is complex, and it is easy to introduce vulnerabilities or bad practices in day-to-day configurations. 
 Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. 
 Because the attack surface and the amount of data produced in Active Directory environments are highly complex and evolving, and because we needed a way to automate the collection and analysis of this data, @_wald0 , @harmj0y , and @CptJesus created BloodHound . 
 
 
 Note: To understand more about Active Directory, we can look at these modules Introduction to Active Directory and Active Direct

- *Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-bloodhound); [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [securelist.com](https://securelist.com/tr/payload-ransomware-via-group-policy/121335/)

**With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account.**

cific certificate template, whereas ESC10 has no restriction. 
 There are two main methods of exploitation, determined by specific registry keys on the Domain Controller: 
 
 StrongCertificateBindingEnforcement is set to 0 (located at HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc). An attacker take control of a user account, modify their UPN, and request a certificate as Administrator. With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account. 
 If CertificateMappingMethods includes the UPN bit (0x4) (located at HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel). An attacker can compromise any account, even those without a userPrincipalName, such as machine accounts, including Domain Controllers, through the proxy account controlled with GenericWrite permissions.  
 
 ESC11 - Relaying NTLM to ICPR 
 If the

- *Disproof:* Refuted when StrongCertificateBindingEnforcement is set to a non-zero value, or when a GenericWrite holder cannot modify the target account's UPN or request a certificate as it. Settle it by checking the registry value on the domain controller and attempting the GenericWrite write plus certificate request; if the value enforces strong mapping and the write or request is denied, the compromise does not occur.
- *Evidence:* high_confidence — [nccgroup.com](https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/kerberos/kerberoast)

**Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.**

ndbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed. 
 
 
 
 
 
 
 
 
 Architecture and Design; Operation 
 
 
 
 
 
 
 Strategy: Attack Surface Reduction 
 
 
 
 Store library, include, and utility files outside of the web document root, if possible. Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them. One common practice is to define a fixed constant in each calling program, then check for the existence of the constant in the library/include file; if the constant does not exist, then the file was directly requested, and it can exit immediately. 
 This significantly reduces the chance of an attacker being able to bypass any protection mechanisms that are in the base program but not in the inclu

- *Disproof:* Refuted when files stored in the web document root or in the same directory are protected by access controls that already prevent direct requests, negating the need for separate storage. Settle it by directly requesting the file under the current layout; if direct access is already denied by the web server controls, the recommended separation is not required for protection.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/22.html); [portswigger.net](https://portswigger.net/web-security/file-path-traversal)

**GenericAll over a user object lets an attacker reset the password, set an SPN for targeted Kerberoasting, or write msDS-KeyCredentialLink for shadow credentials, gaining control of that account.**

When a low-privilege principal holds GenericAll on a user, it can (1) reset the password via net user / Set-ADAccountPassword, (2) set an SPN with Set-DomainObject and Kerberoast the hash offline, or (3) write msDS-KeyCredentialLink with pywhisker/certipy shadow to obtain a TGT as that user. Each path converts a single ACE into full control of the target account.

- *Disproof:* No write access exists on the user object, or the target is a protected admin (AdminSDHolder resets the ACL every 60 minutes).
- *Evidence:* high_confidence — [bloodhound.readthedocs.io](https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html); [github.com](https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md); [learn.microsoft.com](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0)

**WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.**

WriteDACL permits modifying the DACL of the target object. The attacker adds an ACE granting themselves GenericAll, then performs any GenericAll action (password reset, group membership, RBCD). This is the universal escalation primitive: any WriteDACL becomes GenericAll in two steps.

- *Disproof:* The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
- *Evidence:* high_confidence — [bloodhound.readthedocs.io](https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html); [github.com](https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md); [learn.microsoft.com](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0)

**ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.**

lient. 
 
 
 
 
 
 
 
 CVE-2008-3424 
 
 
 
 
 Chain: product does not properly handle wildcards in an authorization policy list, allowing unintended access. 
 
 
 
 
 
 
 
 CVE-2005-1036 
 
 
 
 
 Chain: Bypass of access restrictions due to improper authorization ( CWE-862 ) of a user results from an improperly initialized ( CWE-909 ) I/O permission bitmap 
 
 
 
 
 
 
 
 CVE-2008-4577 
 
 
 
 
 ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions. 
 
 
 
 
 
 
 
 CVE-2007-2925 
 
 
 
 
 Default ACL list for a DNS server does not set certain ACLs, allowing unauthorized DNS queries. 
 
 
 
 
 
 
 
 CVE-2006-6679 
 
 
 
 
 Product relies on the X-Forwarded-For HTTP header for authorization, allowing unintended access by spoofing the header. 
 
 
 
 
 
 
 
 CVE-2005-3623 
 
 
 
 
 OS kernel does not check for a certain privilege before setting

- *Disproof:* Refuted when the system evaluates a negative access right as an explicit denial and the principal is refused the action despite the positive grant. Settle it by assigning a principal both a positive and negative right on the same object and attempting the action; if access is denied while the negative right is present, the mis-evaluation does not occur.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/862.html); [portswigger.net](https://portswigger.net/web-security/access-control)

**GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.**

GenericAll over a group includes the AddMember right. The attacker runs net group <group> <user> /add or Add-ADGroupMember to join a privileged group such as Domain Admins or Account Operators, immediately inheriting its permissions.

- *Disproof:* No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
- *Evidence:* high_confidence — [github.com](https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)

**WriteOwner on an object lets an attacker take ownership of it, then grant themselves WriteDACL and finally GenericAll, achieving full control.**

WriteOwner allows changing the owner attribute. The attacker sets themselves as owner, which implicitly grants WriteDACL, then adds a GenericAll ACE for themselves. This three-step chain (WriteOwner -> WriteDACL -> GenericAll) is the standard path when only ownership rights are available.

- *Disproof:* WriteOwner is absent, or the object's owner cannot be changed by the attacker's principal.
- *Evidence:* high_confidence — [bloodhound.readthedocs.io](https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html); [github.com](https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md); [learn.microsoft.com](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A validation checks that more restrictive file and directory permissions prevent DACL modification, because an unmodified DACL after the attempt proves the control holds.**

Mechanism: the validator attempts a DACL change as the test account, records the response, then reads the DACL back and compares it against the baseline. An unchanged DACL validates the restriction. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the DACL changes after the attempt; then the restriction did not prevent modification and the validation fails.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)

**An access control entry that describes allowed and denied permissions for a principal against a securable object proves the ACL when removing the entry removes the principal action, because the entry is the permission grant.**

Test procedure: record the principal action on an object as the baseline, then remove the describing entry and compare the action against the baseline and against an object without the entry as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. An action that succeeds with the entry and fails without it shows the ACE is the grant.

- *Disproof:* Refuted when removing the describing entry does not change whether the principal can act and the result matches the baseline, so the entry was not the grant. The distinguishing check is the principal action with the entry versus without it.
- *Evidence:* high_confidence — [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/dacl/)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.**

Mechanism: the rejection rule attempts to exercise the permission and compares the result against a control attempt by an account without the entry. Only a successful exercise defeats the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1222/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)

**Finding a privileged account with an active session on a host you can reach is a lookalike: the session is normally the account owner's own, not evidence of movement.**

The classic false positive is opportunistic reuse. An assessor with a foothold finds a host where their account has local administrative rights, notices a domain administrator already has a session there, and treats that as proof the admin was reached. It is not: administrators log into servers they administer as themselves, and an active session is the expected state of a managed estate. The same logic applies on the attacker side of the argument - a real operator also reuses long-lived legitimate Kerberos tickets to gain legitimate access to target resources rather than creating new authentication. The session becomes evidence only when the ticket was extracted or replayed from your foothold host rather than issued to the admin interactively.

- *Disproof:* If the privileged session's ticket was issued to the account at its normal logon station and logon time with no extraction, theft, or replay from another host, then the session reflects the owner operating their own account and the lateral-movement finding is invalidated.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html); [securelist.com](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)

**Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.**

Discard when the ACE report names only those four built-in groups: the DCSync write-up states these are the principals holding the replication rights by default, so no misconfiguration was introduced. It survives when a low-privileged principal, a service account or an unexpected group holds those same rights.

- *Disproof:* Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
- *Evidence:* high_confidence — [nccgroup.com](https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync)

**A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.**

Discard when the report stops at the ACE: the abuse catalogue states these abuses can only be carried out while running commands as the principal listed in the ACE, so an ACE the tester cannot exercise is not an escalation path. It survives when the tester actually assumed that principal and wrote msDS-AllowedToActOnBehalfOfOtherIdentity or a forged SPN.

- *Disproof:* Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
- *Evidence:* high_confidence — [specterops.io](https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/dacl/)

**A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.**

The most common false positive in this class is escalating a graph edge into an incident. BloodHound represents relationships as edges between objects - member of a group, AdminTo, and similar - and its value is finding attack paths that traditional enumeration cannot see, which is exactly why the edges are a capability map. An edge says the ACL permits the transition. It does not say anyone took it. In a real incident the route taken often cannot be reconstructed at all: privileged-access routes such as DCSync, Kerberoasting of privileged service accounts, or Pass-the-Hash/Pass-the-Ticket may be left genuinely unresolved because the telemetry needed to choose between them was not collected. Therefore report a capability with a severity tied to reachability, and reserve incident language for an edge you have independent execution evidence for.

- *Disproof:* If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.
- *Evidence:* high_confidence — [bloodhound.readthedocs.io](https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html); [bloodhound.specterops.io](https://bloodhound.specterops.io/resources/edges/generic-all); [learn.microsoft.com](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
