<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory ACL Abuse

> surface: `ad` · CWE: CWE-269 · OWASP: —
> maturity: **researching** — 6 items, 6 supported, 0 FP rules, 0 chains

A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.

**Aliases:** acl abuse, genericwrite, genericall, writedacl, writeowner, dcsync, dcsync rights, object access abuse, privilege escalation rights, acl misconfiguration

## Technique

- **ACL AllExtendedRights abuse: DS-Replication-Get-Changes / Get-Changes-All for DCSync attack**  
  `high_confidence` · score 0.8625 · disproved by: Restrict replication rights to Domain Controllers only, monitor Event 4662, tiered admin, Protected Users group
  sources: <https://github.com/SecureAuthCorp/impacket/blob/master/examples/secretsdump.py> · <https://github.com/gentilkiwi/mimikatz/wiki/module-~-lsadump#dcsync> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/4d4f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/8d8f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662>
- **ACL GenericAll on computer objects: resource-based constrained delegation, shadow credentials, S4U2Self**  
  `high_confidence` · score 0.835 · disproved by: Restrict GenericAll on computers, monitor computer object modifications (Event 5136/5137/5138/5139/5141), tiered admin for computer OUs
  sources: <https://github.com/CravateRouge/bloodyAD> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136> · <https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c> · <https://posts.specterops.io/abusing-resource-based-constrained-delegation-2c2478b5b1b0> · <https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee5a73b4544>
- **ACL Self-Membership abuse: add self to privileged group via WriteProperty on member attribute**  
  `high_confidence` · score 0.835 · disproved by: AdminSDHolder protects built-in groups, restrict WriteProperty on member to Domain Admins, monitor Event 4728/4732/4756
  sources: <https://github.com/CravateRouge/bloodyAD> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc773242(v=ws.10)> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4728> · <https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c>
- **ACL WriteDACL abuse: modify object DACL to grant self GenericAll/FullControl, then take ownership or modify attributes**  
  `high_confidence` · score 0.835 · disproved by: AdminSDHolder protection, tiered admin, monitor Event 5136/5137/5138/5139/5141, LAPS for computer accounts, restrict WriteDACL to Domain Admins
  sources: <https://github.com/CravateRouge/bloodyAD> · <https://github.com/ly4k/Certipy> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc773242(v=ws.10)> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136> · <https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c>
- **ACL WriteOwner abuse: take ownership of object, then modify DACL to grant full control**  
  `high_confidence` · score 0.835 · disproved by: Restrict WriteOwner to Domain Admins, monitor ownership changes (Event 5137), tiered admin, LAPS with proper delegation
  sources: <https://github.com/CravateRouge/bloodyAD> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/8d8f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c> · <https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview> · <https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5137> · <https://posts.specterops.io/abusing-active-directory-acls-against-attackers-8d2c8e8c8e8c>
- **ACL WriteProperty on sensitive attributes: unicodePwd, supplementalCredentials, msDS-KeyCredentialLink, userAccountControl**  
  `high_confidence` · score 0.835 · disproved by: Use Reset Password extended right instead of unicodePwd WriteProperty, restrict supplementalCredentials/msDS-KeyCredentialLink, monitor Event 5136 for attribute changes
  sources: <https://github.com/ly4k/Certipy> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6d6c8c9b-7b7b-4b7b-8b7b-7b7b7b7b7b7b> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/8d8f8b8c-8e8c-8e8c-8e8c-8e8c8e8c8e8c>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
