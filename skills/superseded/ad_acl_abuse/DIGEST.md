<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory ACL Abuse

> surface: `ad` · CWE: CWE-269 · OWASP: —
> maturity: **mature** — 45 items, 33 supported, 11 FP rules, 1 chains

A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.

**Aliases:** acl abuse, genericwrite, genericall, writedacl, writeowner, dcsync, dcsync rights, object access abuse, privilege escalation rights, acl misconfiguration

## Prerequisite

- **No ACL abuse claim is valid until effective permissions are checked, because a listed entry can be overridden by a later deny or a second control.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the effective permission computation shows the test account is denied despite a listed entry; then the ACL does not grant the claimed access.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>

## Signal

- **DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
- **A CI runner able to reach arbitrary network destinations will hand its inherited credentials to whatever a build step contacts, so build-time egress restriction is an access-control boundary rather than a hardening nicety.**  
  `high_confidence` · score 0.8515 · disproved by: If the runner holds no credentials in its environment, or already denies all non-essential egress, reachability does not translate into credential exposure.
  sources: <https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions> · <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>

## Technique

- **Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
- **Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
- **An ACL inheritance technique verifies WriteDacl abuse by comparing the ACE inheritance response against a baseline container with no writable DACL.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an ACE definition from actual ACL abuse through inheritance.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
- **An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.**  
  `high_confidence` · score 0.85 · disproved by: If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
- **The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when any one of the four ESC1 conditions is absent - enrolment is restricted to privileged objects, the EKU does not enable client authentication, the requester cannot supply a SAN, or manager approval is required. Settle it by inspecting the template flags and attempting an enrollment as a low-privileged user; if the request is denied when the four conditions are not all met, the ESC1 abuse does not hold.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Predictable object identifiers are what make an access-control flaw reachable at scale, so enumeration of the id space is part of the test rather than an optimisation.**  
  `high_confidence` · score 0.8205 · disproved by: Refuted when identifiers are non-sequential, non-guessable, and still authorised server-side: an unauthorised 200 that returns another user's object is the only evidence, not a low entropy id.
  sources: <https://portswigger.net/web-security/access-control> · <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
- **Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.**  
  `high_confidence` · score 0.818 · disproved by: Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
- **With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account.**  
  `high_confidence` · score 0.8155 · disproved by: Refuted when StrongCertificateBindingEnforcement is set to a non-zero value, or when a GenericWrite holder cannot modify the target account's UPN or request a certificate as it. Settle it by checking the registry value on the domain controller and attempting the GenericWrite write plus certificate request; if the value enforces strong mapping and the write or request is denied, the compromise does not occur.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
- **Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.**  
  `high_confidence` · score 0.8055 · disproved by: Refuted when files stored in the web document root or in the same directory are protected by access controls that already prevent direct requests, negating the need for separate storage. Settle it by directly requesting the file under the current layout; if direct access is already denied by the web server controls, the recommended separation is not required for protection.
  sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
- **GenericAll over a user object lets an attacker reset the password, set an SPN for targeted Kerberoasting, or write msDS-KeyCredentialLink for shadow credentials, gaining control of that account.**  
  `high_confidence` · score 0.8 · disproved by: No write access exists on the user object, or the target is a protected admin (AdminSDHolder resets the ACL every 60 minutes).
  sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
- **WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.**  
  `high_confidence` · score 0.8 · disproved by: The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
  sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
- **ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.**  
  `high_confidence` · score 0.7975 · disproved by: Refuted when the system evaluates a negative access right as an explicit denial and the principal is refused the action despite the positive grant. Settle it by assigning a principal both a positive and negative right on the same object and attempting the action; if access is denied while the negative right is present, the mis-evaluation does not occur.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
- **GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.**  
  `high_confidence` · score 0.784 · disproved by: No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
  sources: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
- **WriteOwner on an object lets an attacker take ownership of it, then grant themselves WriteDACL and finally GenericAll, achieving full control.**  
  `high_confidence` · score 0.764 · disproved by: WriteOwner is absent, or the object's owner cannot be changed by the attacker's principal.
  sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>

## Test

- **An ACL abuse test exercises the granted right and compares it against a control attempt, because a right that cannot be exercised is not abuse.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the holder's attempt is denied with the same status as the control; then the ACL entry does not yield the claimed capability.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
- **An Active Directory object whose DACL features an ACE granting a right to another object is proven controllable when the controlling object can exercise that right over the target object, because the ACE designates the caller for the action.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the controlled object cannot exercise the ACE right and the result matches the no-ACE baseline, so the DACL did not grant control. The distinguishing check is the controlled-object action versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
- **AD DACL query is proved by querying the DACL of an AD object and showing a non-admin principal with GenericAll, WriteDACL or GenericWrite rights.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the DACL query shows only administrators and the object owner with those rights, and no other principal appears in the ACL.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
- **An ACL abuse test verifies GenericAll DACL abuse by comparing the ACE granting GenericAll against a baseline object with no writable DACL.**  
  `high_confidence` · score 0.924 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable ACL from a writable DACL that grants actual control.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>

## Validation

- **A validation checks that more restrictive file and directory permissions prevent DACL modification, because an unmodified DACL after the attempt proves the control holds.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the DACL changes after the attempt; then the restriction did not prevent modification and the validation fails.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
- **An access control entry that describes allowed and denied permissions for a principal against a securable object proves the ACL when removing the entry removes the principal action, because the entry is the permission grant.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when removing the describing entry does not change whether the principal can act and the result matches the baseline, so the entry was not the grant. The distinguishing check is the principal action with the entry versus without it.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md> · <https://www.thehacker.recipes/ad/movement/dacl/>

## Fp Rule

- **A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
- **Finding a privileged account with an active session on a host you can reach is a lookalike: the session is normally the account owner's own, not evidence of movement.**  
  `high_confidence` · score 0.8875 · disproved by: If the privileged session's ticket was issued to the account at its normal logon station and logon time with no extraction, theft, or replay from another host, then the session reflects the owner operating their own account and the lateral-movement finding is invalidated.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
  sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
- **A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
  sources: <https://www.thehacker.recipes/ad/movement/dacl/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
- **A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.**  
  `high_confidence` · score 0.836 · disproved by: If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.
  sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://bloodhound.specterops.io/resources/edges/generic-all> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0>

## Variant

- **The takeown variant abuses ACLs by taking ownership first, because ownership lets the taker rewrite the DACL and grant themselves any right.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if takeown is refused for the test account or the owner does not change; then ownership cannot be seized and the variant fails.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
- **A GenericAll variant of ACL abuse is a combination of almost all other rights over an object, because GenericAll grants the full set of write and control rights in a single ACE.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a GenericAll caller cannot perform write actions that the specific-right baseline allows, so GenericAll did not combine the rights. The distinguishing check is the GenericAll action set versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
- **GenericAll ACL abuse is a variant where GenericAll permission on an AD object allows the holder to perform every operation on that object.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the ACL query shows the principal has no GenericAll right on the object and an attempted write is denied by the directory.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
- **GenericWrite ACL abuse is a variant where GenericWrite permission allows modifying attributes of an AD object such as group membership or SPN.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the attribute write is denied and the object attributes are unchanged after the probe.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
- **WriteDACL ACL abuse is a variant where WriteDACL permission allows rewriting the discretionary ACL of an AD object to grant full control.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the principal cannot write the DACL and the ACL remains unchanged after the attempted modification.
  sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>

## False-positive rules

- **Hypothesis:** ACL abuse occurred: BloodHound shows a path from the compromised principal to Domain Admins
  - **Invalidated by:** no execution evidence existed for any hop; the edges record what the ACL permits, and in the real incident the route taken was left unresolved because the needed telemetry was never collected
  - **Rule:** an ACL edge is a capability finding, not an exploitation finding; report incident language only for a hop with independent execution evidence, and otherwise severity-track it as a latent misconfiguration

- **Hypothesis:** A user with GenericAll on an object proves account takeover
  - **Invalidated by:** the attempt to use the permission was denied by a second control, so GenericAll alone did not yield takeover
  - **Rule:** a powerful ACL entry is not takeover until it can actually be exercised; test the permission, not just its presence

- **Hypothesis:** An ACL that lists many principals proves the object is over-exposed
  - **Invalidated by:** only one listed principal could act and the rest were denied by effective permissions, so the listing overstated the exposure
  - **Rule:** an ACL listing is not effective exposure; require a listed principal to actually act before reporting ACL abuse

- **Hypothesis:** A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.
  - **Invalidated by:** Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
  - **Rule:** A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.

- **Hypothesis:** Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.
  - **Invalidated by:** Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
  - **Rule:** Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.

- **Hypothesis:** A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.
  - **Invalidated by:** Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
  - **Rule:** A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.
