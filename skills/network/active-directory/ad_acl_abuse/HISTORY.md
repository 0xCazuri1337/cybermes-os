# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 32 (supported 32), FP rules 11, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 134 diff lines
- items: 32 (supported 32), FP rules 11, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -2,7 +2,7 @@
 id: "ad_acl_abuse-hunting"
 name: "Active Directory ACL Abuse"
 class_id: "ad_acl_abuse"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Active Directory ACL Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -180,3 +180,122 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/ad_acl_abuse/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_acl_abuse`
+
+
+## Purpose & Scope
+
+Hunting skill for **Active Directory ACL Abuse** (class `ad_acl_abuse`, surface `ad`, CWE CWE-269, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 32 curated items (32 supported), 11 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A CI runner able to reach arbitrary network destinations will hand its inherited credentials to whatever a build step contacts, so build-time egress restriction is an access-control boundary rather than a hardening nicety.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the runner holds no credentials in its environment, or already denies all non-essential egress, reachability does not translate into credential exposure.
+  - Sources: <https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions> · <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>
+- DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+
+
+## Prerequisites & Inputs
+
+- No ACL abuse claim is valid until effective permissions are checked, because a listed entry can be overridden by a later deny or a second control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the effective permission computation shows the test account is denied despite a listed entry; then the ACL does not grant the claimed access.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the system evaluates a negative access right as an explicit denial and the principal is refused the action despite the positive grant. Settle it by assigning a principal both a positive and negative right on the same object and attempting the action; if access is denied while the negative right is present, the mis-evaluation does not occur.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
+- An ACL inheritance technique verifies WriteDacl abuse by comparing the ACE inheritance response against a baseline container with no writable DACL.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an ACE definition from actual ACL abuse through inheritance.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
+- An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
+- GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- GenericAll over a user object lets an attacker reset the password, set an SPN for targeted Kerberoasting, or write msDS-KeyCredentialLink for shadow credentials, gaining control of that account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No write access exists on the user object, or the target is a protected admin (AdminSDHolder resets the ACL every 60 minutes).
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when files stored in the web document root or in the same directory are protected by access controls that already prevent direct requests, negating the need for separate storage. Settle it by directly requesting the file under the current layout; if direct access is already denied by the web server controls, the recommended separation is not required for protection.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- Predictable object identifiers are what make an access-control flaw reachable at scale, so enumeration of the id space is part of the test rather than an optimisation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when identifiers are non-sequential, non-guessable, and still authorised server-side: an unauthorised 200 that returns another user's object is the only evidence, not a low entropy id.
+  - Sources: <https://portswigger.net/web-security/access-control> · <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
+- The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when any one of the four ESC1 conditions is absent - enrolment is restricted to privileged objects, the EKU does not enable client authentication, the requester cannot supply a SAN, or manager approval is required. Settle it by inspecting the template flags and attempting an enrollment as a low-privileged user; if the request is denied when the four conditions are not all met, the ESC1 abuse does not hold.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+- Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
+- With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when StrongCertificateBindingEnforcement is set to a non-zero value, or when a GenericWrite holder cannot modify the target account's UPN or request a certificate as it. Settle it by checking the registry value on the domain controller and attempting the GenericWrite write plus certificate request; if the value enforces strong mapping and the write or request is denied, the compromise does not occur.
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
+- WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- WriteOwner on an object lets an attacker take ownership of it, then grant themselves WriteDACL and finally GenericAll, achieving full control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** WriteOwner is absent, or the object's owner cannot be changed by the attacker's principal.
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A validation checks that more restrictive file and directory permissions prevent DACL modification, because an unmodified DACL after the attempt proves the control holds.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the DACL changes after the attempt; then the restriction did not prevent modification and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- An access control entry that describes allowed and denied permissions for a principal against a securable object proves the ACL when removing the entry removes the principal action, because the entry is the permission grant.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when removing the describing entry does not change whether the principal can act and the result matches the baseline, so the entry was not the grant. The distinguishing check is the principal action with the entry versus without it.
+  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md> · <https://www.thehacker.recipes/ad/movement/dacl/>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **ACL abuse occurred: BloodHound shows a path from the compromised principal to Domain Admins** — killed by: no execution evidence existed for any hop; the edges record what the ACL permits, and in the real incident the route taken was left unresolved because the needed telemetry was never collected
+- **A user with GenericAll on an object proves account takeover** — killed by: the attempt to use the permission was denied by a second control, so GenericAll alone did not yield takeover
+- **An ACL that lists many principals proves the object is over-exposed** — killed by: only one listed principal could act and the rest were denied by effective permissions, so the listing overstated the exposure
+- **A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.** — killed by: Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
+- **Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.** — killed by: Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
+- **A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.** — killed by: Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
... (truncated)
```

## 2026-12-27 10:58 — 30 diff lines
- items: 32 (supported 31), FP rules 10, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 32 items, 32 supported, 11 FP rules, 1 chains
+> evidence: 32 items, 31 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -111,9 +111,6 @@
 
 ## False-positive rules (when to reject it)
 
-- A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.
-  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://bloodhound.specterops.io/resources/edges/generic-all> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0>
 - A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
   - Sources: <https://www.thehacker.recipes/ad/movement/dacl/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
@@ -184,7 +181,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **Active Directory ACL Abuse** (class `ad_acl_abuse`, surface `ad`, CWE CWE-269, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 32 curated items (32 supported), 11 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **Active Directory ACL Abuse** (class `ad_acl_abuse`, surface `ad`, CWE CWE-269, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 32 curated items (31 supported), 10 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
```
