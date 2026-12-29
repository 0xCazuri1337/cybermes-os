<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory Enumeration

> surface: `ad` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 5 items, 5 supported, 0 FP rules, 0 chains

Domain membership is queryable without authentication on common paths, so the directory's own structure discloses the map needed to attack it.

**Aliases:** ad enumeration, domain enumeration, ldap enumeration of ad, cldap, trust enumeration, domain trust enumeration

## Technique

- **Certipy for AD CS enumeration: certificate template abuse, ESC1-ESC11, NTLM relay to AD CS**  
  `high_confidence` · score 0.89 · disproved by: Remove dangerous template perms, enable approval, EPA, restrict NTLM, monitor Event 4886, 4887
  sources: <https://github.com/dirkjanm/PKINITtools> · <https://github.com/ly4k/Certipy> · <https://github.com/ly4k/Certipy/wiki/ESC1> · <https://github.com/topotam/PetitPotam> · <https://posts.specterops.io/certified-pre-owned-d95910965cd2>
- **Advanced BloodHound/Cypher queries for AD enumeration: SharpEdges, custom queries for privilege escalation paths**  
  `high_confidence` · score 0.835 · disproved by: Tiered admin, monitoring BloodHound collection (Event 4662, 5136), restrict LDAP
  sources: <https://github.com/BloodHoundAD/SharpEdges> · <https://github.com/SpecterOps/BloodHound> · <https://github.com/fox-it/BloodHound.py> · <https://github.com/ly4k/Certipy/wiki/Shadow-Credentials> · <https://posts.specterops.io/detecting-bloodhound-collection-activity-7d4f5b5b5b5b>
- **Group Policy Preferences (GPP) password enumeration: SYSVOL cpassword, Groups.xml, Services.xml, ScheduledTasks.xml**  
  `high_confidence` · score 0.835 · disproved by: Remove GPP passwords, use LAPS, restrict SYSVOL read, delete old policies
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Get-GPPPassword.ps1> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/t0thkr1s/gpp-decrypt> · <https://learn.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-025> · <https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview>
- **Kerberos delegation enumeration: unconstrained, constrained, resource-based constrained, RBCD abuse paths**  
  `high_confidence` · score 0.835 · disproved by: Avoid unconstrained, constrain delegation, monitor msDS-AllowedToActOnBehalfOfOtherIdentity writes, Protected Users group
  sources: <https://github.com/BloodHoundAD/SharpEdges> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection/protected-users-security-group> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://posts.specterops.io/kerberos-resource-based-constrained-delegation-9f5b5b5b5b5b>
- **LDAP anonymous enumeration: RootDSE, naming contexts, schema, domain controllers, trusts without credentials**  
  `high_confidence` · score 0.763 · disproved by: Restrict anonymous LDAP (dsHeuristics), LDAP signing, LDAPS only, network segmentation
  sources: <https://github.com/cddmp/enum4linux-ng> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/restrict-anonymous-active-directory>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
