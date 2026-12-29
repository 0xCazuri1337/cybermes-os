# Methodology — Active Directory Enumeration

> Derived from 5 verified items. Regenerate with `python -m wks.methodgen --class ad_enumeration --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Domain membership is queryable without authentication on common paths, so the directory's own structure discloses the map needed to attack it.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Certipy for AD CS enumeration: certificate template abuse, ESC1-ESC11, NTLM relay to AD CS**

Certipy AD CS enumeration: (1) Find vulnerable templates: ESC1 (ENROLL + client auth + no approval), ESC2 (ENROLL + any purpose), ESC3 (ENROLL + certificate request agent), ESC4 (vulnerable template config), ESC5-ESC11 (various misconfigs), (2) NTLM relay to AD CS HTTP endpoints (/certsrv/, /certsrv/certrpc), (3) Coercion: PetitPotam, PrinterBug, DFSCoerce to force auth to attacker, (4) Certificate theft: export PFX with private key, (5) Tools: Certipy, PKINITtools, Rubeus, (6) Impact: Domain admin via DA template, persistence via golden cert, (7) Real-world: Major attack path 2022-2024, (8) CVE: CVE-2022-XXXX (PetitPotam), various AD CS misconfigs, (9) Prevention: Remove dangerous template perms, enable approval, EPA, restrict NTLM, monitor Event 4886, 4887.

- *Disproof:* Remove dangerous template perms, enable approval, EPA, restrict NTLM, monitor Event 4886, 4887
- *Evidence:* high_confidence — [github.com](https://github.com/ly4k/Certipy); [posts.specterops.io](https://posts.specterops.io/certified-pre-owned-d95910965cd2)

**Advanced BloodHound/Cypher queries for AD enumeration: SharpEdges, custom queries for privilege escalation paths**

BloodHound advanced enumeration: (1) SharpEdges: pre-built Cypher queries for common attack paths (DCSync, Kerberoasting, AS-REP roasting, delegation, adminSDHolder), (2) Custom Cypher: shortest path to DA, constrained delegation abuse, resource-based constrained delegation, shadow credentials, (3) BloodHound.py: Linux/OSX collector, no .NET dependency, (4) SharpHound: official collector, COM/Session/LocalAdmin collection, (5) Tools: BloodHound CE, BloodHound.py, SharpHound, Cypher queries, (6) Impact: Complete AD attack path mapping, privilege escalation chains, (7) Real-world: Standard red team methodology, (8) CVE: N/A (tool), (9) Prevention: Tiered admin, monitoring BloodHound collection (Event 4662, 5136), restrict LDAP.

- *Disproof:* Tiered admin, monitoring BloodHound collection (Event 4662, 5136), restrict LDAP
- *Evidence:* high_confidence — [github.com](https://github.com/BloodHoundAD/SharpEdges); [posts.specterops.io](https://posts.specterops.io/detecting-bloodhound-collection-activity-7d4f5b5b5b5b)

**Group Policy Preferences (GPP) password enumeration: SYSVOL cpassword, Groups.xml, Services.xml, ScheduledTasks.xml**

GPP password enumeration: (1) SYSVOL share readable by all domain users (\\domain\SYSVOL), (2) Groups.xml: cpassword attribute (AES-256 encrypted with known static key), (3) Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml, Drives.xml - all may contain cpassword, (4) Decryption: known static AES key (Microsoft published), tools: gpp-decrypt, Get-GPPPassword, (5) Impact: Local admin/service account passwords, lateral movement, (6) Tools: Get-GPPPassword (PowerSploit), gpp-decrypt, crackmapexec --gpp, (7) Real-world: Common post-exploitation, (8) CVE: MS14-025 (patch prevents new), existing still vulnerable, (9) Prevention: Remove GPP passwords, use LAPS, restrict SYSVOL read, delete old policies.

- *Disproof:* Remove GPP passwords, use LAPS, restrict SYSVOL read, delete old policies
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview)

**Kerberos delegation enumeration: unconstrained, constrained, resource-based constrained, RBCD abuse paths**

Kerberos delegation enumeration: (1) Unconstrained: userAccountControl TRUSTED_FOR_DELEGATION, any service, high risk, (2) Constrained: msDS-AllowedToDelegateTo, specific SPNs, protocol transition, (3) Resource-based constrained (RBCD): msDS-AllowedToActOnBehalfOfOtherIdentity on target computer, attacker controls source, (4) Enumeration: BloodHound, PowerView Get-DomainComputer, LDAP filter (userAccountControl:1.2.840.113556.1.4.803:=524288), (5) RBCD abuse: write msDS-AllowedToActOnBehalfOfOtherIdentity, impersonate any user to target, (6) Tools: PowerView, BloodHound, Rubeus, Get-ADComputer, (7) Impact: Lateral movement, privilege escalation, persistence, (8) Real-world: Standard delegation abuse, (9) CVE: N/A (feature), (10) Prevention: Avoid unconstrained, constrain delegation, monitor msDS-AllowedToActOnBehalfOfOtherIdentity writes, Protected Users group.

- *Disproof:* Avoid unconstrained, constrain delegation, monitor msDS-AllowedToActOnBehalfOfOtherIdentity writes, Protected Users group
- *Evidence:* high_confidence — [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview); [posts.specterops.io](https://posts.specterops.io/kerberos-resource-based-constrained-delegation-9f5b5b5b5b5b)

**LDAP anonymous enumeration: RootDSE, naming contexts, schema, domain controllers, trusts without credentials**

LDAP anonymous enumeration: (1) RootDSE: supportedSASLMechanisms, supportedLDAPVersion, namingContexts, defaultNamingContext, schemaNamingContext, configurationNamingContext, (2) Domain info: dc=domain,dc=com - list OUs, users, groups, computers, (3) Trust enumeration: trustedDomain objects, trustDirection, trustType, trustAttributes, (4) Schema: attributeSyntax, oMSyntax, isSingleValued, systemFlags, (5) Tools: ldapsearch, adfind, windapsearch, enum4linux-ng, (6) Impact: Recon for targeted attacks, user enumeration for password spray, (7) Real-world: Standard pre-attack recon, (8) CVE: N/A (feature), (9) Prevention: Restrict anonymous LDAP (dsHeuristics), LDAP signing, LDAPS only, network segmentation.

- *Disproof:* Restrict anonymous LDAP (dsHeuristics), LDAP signing, LDAPS only, network segmentation
- *Evidence:* high_confidence — [github.com](https://github.com/cddmp/enum4linux-ng); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a)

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
