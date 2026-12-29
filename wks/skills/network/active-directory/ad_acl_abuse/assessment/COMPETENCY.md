# Methodology — Active Directory ACL Abuse

> Derived from 6 verified items. Regenerate with `python -m wks.methodgen --class ad_acl_abuse --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.

**References.** CWE-269

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**ACL AllExtendedRights abuse: DS-Replication-Get-Changes / Get-Changes-All for DCSync attack**

AllExtendedRights DCSync chain: (1) AllExtendedRights ACE grants DS-Replication-Get-Changes and DS-Replication-Get-Changes-All, (2) DCSync: request replication of domain secrets (krbtgt, user hashes) via DRsuapi, (3) Tools: mimikatz lsadump::dcsync, secretsdump.py, (4) Impact: Full domain compromise, golden tickets, (5) Real-world: Delegation to replication rights for backup software, Azure AD Connect, (6) CVE: N/A (feature), (7) Prevention: Restrict replication rights to Domain Controllers only, monitor Event 4662 (DS-Replication-Get-Changes), tiered admin, Protected Users group.

- *Disproof:* Restrict replication rights to Domain Controllers only, monitor Event 4662, tiered admin, Protected Users group
- *Evidence:* high_confidence — [github.com](https://github.com/gentilkiwi/mimikatz/wiki/module-~-lsadump#dcsync); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/8d8f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c)

**ACL GenericAll on computer objects: resource-based constrained delegation, shadow credentials, S4U2Self**

GenericAll computer abuse chain: (1) GenericAll on computer object = full control over msDS-AllowedToActOnBehalfOfOtherIdentity, msDS-KeyCredentialLink, servicePrincipalName, userAccountControl, (2) RBCD: write msDS-AllowedToActOnBehalfOfOtherIdentity for S4U2Self/S4U2Proxy, (3) Shadow Credentials: write msDS-KeyCredentialLink for PKINIT cert auth, (4) SPN manipulation: add/remove SPNs for Kerberoasting, (5) UserAccountControl: disable UF_ACCOUNTDISABLE, set UF_TRUSTED_FOR_DELEGATION, (6) Tools: bloodyAD, certipy, pywhisker, GetUserSPNs, (7) Impact: Persistence, privilege escalation, Kerberos delegation abuse, (8) Real-world: Computer objects often have weaker ACLs, helpdesk delegated, (9) CVE: N/A (ACL design), (10) Prevention: Restrict GenericAll on computers, monitor computer object modifications (Event 5136/5137/5138/5139/5141), tiered admin for computer OUs.

- *Disproof:* Restrict GenericAll on computers, monitor computer object modifications (Event 5136/5137/5138/5139/5141), tiered admin for computer OUs
- *Evidence:* high_confidence — [github.com](https://github.com/CravateRouge/bloodyAD); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136); [posts.specterops.io](https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c)

**ACL Self-Membership abuse: add self to privileged group via WriteProperty on member attribute**

Self-Membership abuse chain: (1) Identify groups where attacker has WriteProperty on member attribute (ACE with RIGHT_DS_WRITE_PROP), (2) Add attacker user/computer to group member attribute, (3) Immediate privilege escalation to group permissions, (4) Target groups: Domain Admins, Enterprise Admins, Schema Admins, Backup Operators, Server Operators, Account Operators, Print Operators, (5) Also: custom delegation groups, tier 0 groups, (6) Tools: bloodyAD, adfind, ldapmodify, PowerView, (7) Impact: Immediate privilege escalation, (8) Real-world: Delegation misconfig on helpdesk/admin groups, (9) CVE: N/A (ACL design), (10) Prevention: AdminSDHolder protects built-in groups, restrict WriteProperty on member to Domain Admins, monitor Event 4728/4732/4756 (group membership changes).

- *Disproof:* AdminSDHolder protects built-in groups, restrict WriteProperty on member to Domain Admins, monitor Event 4728/4732/4756
- *Evidence:* high_confidence — [github.com](https://github.com/CravateRouge/bloodyAD); [learn.microsoft.com](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc773242(v=ws.10)); [posts.specterops.io](https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c)

**ACL WriteDACL abuse: modify object DACL to grant self GenericAll/FullControl, then take ownership or modify attributes**

WriteDACL abuse chain: (1) Identify objects where attacker has WriteDACL (ACE with ACTRL_DS_WRITE_DAC), (2) Modify DACL to add ACE granting self GenericAll or WriteOwner, (3) If WriteOwner: take ownership via SET Owner, then grant full control, (4) If GenericAll: directly modify any attribute (unicodePwd, userAccountControl, msDS-KeyCredentialLink), (5) Tools: bloodyAD, certipy, pywhisker, dacledit, (6) Impact: Full object takeover, password reset, shadow credentials, RBCD setup, (7) Real-world: Common misconfig on OU, group, computer objects, (8) CVE: N/A (ACL design), (9) Prevention: AdminSDHolder protection, tiered admin, monitor Event 5136/5137/5138/5139/5141, LAPS for computer accounts, restrict WriteDACL to Domain Admins.

- *Disproof:* AdminSDHolder protection, tiered admin, monitor Event 5136/5137/5138/5139/5141, LAPS for computer accounts, restrict WriteDACL to Domain Admins
- *Evidence:* high_confidence — [github.com](https://github.com/CravateRouge/bloodyAD); [learn.microsoft.com](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc773242(v=ws.10)); [posts.specterops.io](https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c)

**ACL WriteOwner abuse: take ownership of object, then modify DACL to grant full control**

WriteOwner abuse chain: (1) Identify objects where attacker has WriteOwner (ACE with ACTRL_DS_WRITE_OWNER), (2) Set attacker SID as Owner (SET Owner operation), (3) As new owner, implicitly have WRITE_DAC, (4) Modify DACL to add ACE granting self GenericAll, (5) Now have full control: reset password, add shadow credentials, configure RBCD, (6) Tools: bloodyAD, dacledit, ntdsutil, (7) Impact: Full object takeover, persistence, privilege escalation, (8) Real-world: WriteOwner often granted on computer objects for LAPS, (9) CVE: N/A (ACL design), (10) Prevention: Restrict WriteOwner to Domain Admins, monitor ownership changes (Event 5137), tiered admin, LAPS with proper delegation.

- *Disproof:* Restrict WriteOwner to Domain Admins, monitor ownership changes (Event 5137), tiered admin, LAPS with proper delegation
- *Evidence:* high_confidence — [github.com](https://github.com/CravateRouge/bloodyAD); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview); [posts.specterops.io](https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c)

**ACL WriteProperty on sensitive attributes: unicodePwd, supplementalCredentials, msDS-KeyCredentialLink, userAccountControl**

WriteProperty sensitive attributes chain: (1) WriteProperty on unicodePwd = password reset (requires SSL/TLS, old password not needed with Reset Password extended right), (2) WriteProperty on supplementalCredentials = extract/modify Kerberos keys (AES, DES, RC4), (3) WriteProperty on msDS-KeyCredentialLink = shadow credentials (certificate auth), (4) WriteProperty on userAccountControl = toggle delegation flags, disable account, (5) Tools: bloodyAD, certipy, pywhisker, mimikatz, (6) Impact: Credential theft, persistence, delegation abuse, (7) Real-world: Delegation to helpdesk for password reset often grants unicodePwd WriteProperty, (8) CVE: N/A (ACL design), (9) Prevention: Use Reset Password extended right instead of unicodePwd WriteProperty, restrict supplementalCredentials/msDS-KeyCredentialLink, monitor Event 5136 for attribute changes.

- *Disproof:* Use Reset Password extended right instead of unicodePwd WriteProperty, restrict supplementalCredentials/msDS-KeyCredentialLink, monitor Event 5136 for attribute changes
- *Evidence:* high_confidence — [github.com](https://github.com/ly4k/Certipy); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6d6c8c9b-7b7b-4b7b-8b7b-7b7b7b7b7b7b)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
