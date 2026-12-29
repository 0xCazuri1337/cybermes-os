# Methodology — Kerberos Authentication Weaknesses

> Derived from 26 verified items. Regenerate with `python -m wks.methodgen --class ad_kerberos --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.

**References.** CWE-287

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**AS-REP Roasting extracts Kerberos AS-REP for users with pre-authentication disabled, enabling offline password cracking**

AS-REP Roasting targets users with 'Do not require Kerberos preauthentication' (UF_DONT_REQUIRE_PREAUTH) set. Attack: (1) Enumerate users with pre-auth disabled via LDAP (userAccountControl & 4194304), (2) Request AS-REP for each user (no pre-auth required), (3) Extract encrypted AS-REP (etype 18 AES256, 17 AES128, 23 RC4), (4) Offline crack with hashcat/john (-m 18200). Tools: Rubeus asreproast, impacket GetNPUsers.py, Kerbrute. Detection: Event ID 4768 (Kerberos AS request) with pre-auth type 0, high volume of AS requests for non-existent users. Mitigation: Enable pre-auth for all users, use strong passwords, AES encryption only, monitor 4768 anomalies.

- *Disproof:* Pre-authentication enforced for all users, AES-only encryption, strong password policy, Kerberos logging monitored
- *Evidence:* high_confidence — [harmj0y-asrep-roasting](local://harmj0y-asrep-roasting); [impacket-getnpusers](local://impacket-getnpusers); [kerbrute-github](local://kerbrute-github)

**Kerberoasting extracts Kerberos TGS for SPNs, enabling offline cracking of service account passwords**

Kerberoasting targets service accounts with SPNs (Service Principal Names). Attack: (1) Enumerate SPNs via LDAP (servicePrincipalName attribute), (2) Request TGS for each SPN (TGS-REQ with SPN), (3) Extract encrypted TGS (etype 18 AES256, 17 AES128, 23 RC4), (4) Offline crack with hashcat/john (-m 13100). Service accounts often have weak passwords and high privileges. Tools: Rubeus kerberoast, impacket GetUserSPNs.py, Kerbrute, PowerView Get-DomainSPNTicket. Detection: Event ID 4769 (Kerberos TGS request) for service accounts, high volume TGS requests. Mitigation: Strong service account passwords (25+ chars), Managed Service Accounts (gMSA), AES encryption, SPN hygiene, monitor 4769 anomalies.

- *Disproof:* Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, Kerberos logging monitored
- *Evidence:* high_confidence — [impacket-getuserspns](local://impacket-getuserspns); [mitre-t1558-003](local://mitre-t1558-003); [powerview-kerberoast](local://powerview-kerberoast)

**KrbRelayX relays Kerberos authentication (AP-REQ) to LDAP/HTTP for privilege escalation via RBCD configuration**

KrbRelayX relays Kerberos AP-REQ (not NTLM) to LDAP/HTTP endpoints for RBCD abuse. Attack: (1) Coerce high-priv account (DC, admin) to authenticate to attacker via Kerberos (PetitPotam with Kerberos, RPC), (2) Relay AP-REQ to LDAP on target DC, (3) Use relayed auth to write msDS-AllowedToActOnBehalfOfOtherIdentity on target computer (RBCD), (4) Create machine account, configure RBCD, impersonate admin via S4U. Tools: KrbRelayX (krbrelayx.py), PetitPotam (Kerberos mode), Rubeus s4u. Detection: LDAP write to msDS-AllowedToActOnBehalfOfOtherIdentity from unusual source, Kerberos relay indicators. Mitigation: EPA on LDAP (LDAP signing/channel binding), disable Kerberos relay, protect computer objects, MachineAccountQuota=0.

- *Disproof:* LDAP signing/channel binding enforced, Kerberos relay mitigated, computer objects protected, MachineAccountQuota=0
- *Evidence:* high_confidence — [cube0x0-krblayx](local://cube0x0-krblayx); [krblayx-github](local://krblayx-github); [ldap-channel-binding](local://ldap-channel-binding)

**AS-REP Roasting extracts Kerberos AS-REP for users with pre-authentication disabled, enabling offline password cracking**

AS-REP Roasting targets users with 'Do not require Kerberos preauthentication' (UF_DONT_REQUIRE_PREAUTH) set. Attack: (1) Enumerate users with pre-auth disabled via LDAP (userAccountControl & 4194304), (2) Request AS-REP for each user (no pre-auth required), (3) Extract encrypted AS-REP (etype 18 AES256, 17 AES128, 23 RC4), (4) Offline crack with hashcat/john (-m 18200). Tools: Rubeus asreproast, impacket GetNPUsers.py, Kerbrute. Detection: Event ID 4768 (Kerberos AS request) with pre-auth type 0, high volume of AS requests for non-existent users. Mitigation: Enable pre-auth for all users, use strong passwords, AES encryption only, monitor 4768 anomalies.

- *Disproof:* Pre-authentication enforced for all users, AES-only encryption, strong password policy, Kerberos logging monitored
- *Evidence:* high_confidence — [harmj0y-asrep-roasting](local://harmj0y-asrep-roasting); [impacket-getnpusers](local://impacket-getnpusers); [kerbrute-github](local://kerbrute-github)

**Kerberoasting extracts Kerberos TGS for SPNs, enabling offline cracking of service account passwords**

Kerberoasting targets service accounts with SPNs (Service Principal Names). Attack: (1) Enumerate SPNs via LDAP (servicePrincipalName attribute), (2) Request TGS for each SPN (TGS-REQ with SPN), (3) Extract encrypted TGS (etype 18 AES256, 17 AES128, 23 RC4), (4) Offline crack with hashcat/john (-m 13100). Service accounts often have weak passwords and high privileges. Tools: Rubeus kerberoast, impacket GetUserSPNs.py, Kerbrute, PowerView Get-DomainSPNTicket. Detection: Event ID 4769 (Kerberos TGS request) for service accounts, high volume TGS requests. Mitigation: Strong service account passwords (25+ chars), Managed Service Accounts (gMSA), AES encryption, SPN hygiene, monitor 4769 anomalies.

- *Disproof:* Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, Kerberos logging monitored
- *Evidence:* high_confidence — [impacket-getuserspns](local://impacket-getuserspns); [mitre-t1558-003](local://mitre-t1558-003); [powerview-kerberoast](local://powerview-kerberoast)

**KrbRelayX relays Kerberos authentication (AP-REQ) to LDAP/HTTP for privilege escalation via RBCD configuration**

KrbRelayX relays Kerberos AP-REQ (not NTLM) to LDAP/HTTP endpoints for RBCD abuse. Attack: (1) Coerce high-priv account (DC, admin) to authenticate to attacker via Kerberos (PetitPotam with Kerberos, RPC), (2) Relay AP-REQ to LDAP on target DC, (3) Use relayed auth to write msDS-AllowedToActOnBehalfOfOtherIdentity on target computer (RBCD), (4) Create machine account, configure RBCD, impersonate admin via S4U. Tools: KrbRelayX (krbrelayx.py), PetitPotam (Kerberos mode), Rubeus s4u. Detection: LDAP write to msDS-AllowedToActOnBehalfOfOtherIdentity from unusual source, Kerberos relay indicators. Mitigation: EPA on LDAP (LDAP signing/channel binding), disable Kerberos relay, protect computer objects, MachineAccountQuota=0.

- *Disproof:* LDAP signing/channel binding enforced, Kerberos relay mitigated, computer objects protected, MachineAccountQuota=0
- *Evidence:* high_confidence — [cube0x0-krblayx](local://cube0x0-krblayx); [krblayx-github](local://krblayx-github); [ldap-channel-binding](local://ldap-channel-binding)

**Golden Ticket forges Kerberos TGT using KRBTGT hash for domain-wide persistence as any user**

Golden Ticket forges a valid Kerberos TGT using the KRBTGT account hash. Requirements: (1) Domain admin or equivalent to extract KRBTGT hash (DCSync, Mimikatz lsadump::dcsync /domain /user:krbtgt), (2) Target domain SID, (3) Target username (any, including non-existent). Attack: (1) Extract KRBTGT NTLM/AES hash, (2) Forge TGT with Mimikatz kerberos::golden or Rubeus golden, (3) Inject ticket (Rubeus ptt / Mimikatz kerberos::ptt), (4) Access any resource as forged user. Ticket valid for 10 years by default. Detection: PAC validation failures, TGT lifetime anomalies, KRBTGT password age. Mitigation: Rotate KRBTGT password twice (105 days apart), Protected Users group, Credential Guard, monitor KRBTGT password changes (Event 4769 for krbtgt).

- *Disproof:* KRBTGT rotated regularly, Protected Users group, Credential Guard enabled, AES-only Kerberos, PAC validation enforced
- *Evidence:* high_confidence — [adsecurity-golden-ticket](local://adsecurity-golden-ticket); [krbtgt-rotation](local://krbtgt-rotation); [mimikatz-golden-ticket](local://mimikatz-golden-ticket)

**Pass-the-Ticket injects stolen Kerberos TGT/TGS tickets into current session for authentication as another user**

PtT extracts Kerberos tickets (TGT for user, TGS for service) from LSASS memory and injects them into current logon session. Tools: Mimikatz sekurlsa::tickets /export, Rubeus dump /ptt, Kekeo tgt::ask / ptt. Silver Ticket (forged TGS) targets specific service with service account hash. Golden Ticket (forged TGT) targets domain with KRBTGT hash. Detection: Event ID 4624 logon type 9, 4672 special privileges, PAC validation failures. Mitigation: Protected Users, Credential Guard, KRBTGT rotation, PAC validation.

- *Disproof:* Credential Guard, Protected Users, KRBTGT rotated regularly, PAC validation enforced, AES-only Kerberos
- *Evidence:* high_confidence — [adsecurity-golden-silver](local://adsecurity-golden-silver); [kekeo-github](local://kekeo-github); [mimikatz-tickets](local://mimikatz-tickets)

**Golden Ticket forges Kerberos TGT using KRBTGT hash for domain-wide persistence as any user**

Golden Ticket forges a valid Kerberos TGT using the KRBTGT account hash. Requirements: (1) Domain admin or equivalent to extract KRBTGT hash (DCSync, Mimikatz lsadump::dcsync /domain /user:krbtgt), (2) Target domain SID, (3) Target username (any, including non-existent). Attack: (1) Extract KRBTGT NTLM/AES hash, (2) Forge TGT with Mimikatz kerberos::golden or Rubeus golden, (3) Inject ticket (Rubeus ptt / Mimikatz kerberos::ptt), (4) Access any resource as forged user. Ticket valid for 10 years by default. Detection: PAC validation failures, TGT lifetime anomalies, KRBTGT password age. Mitigation: Rotate KRBTGT password twice (105 days apart), Protected Users group, Credential Guard, monitor KRBTGT password changes (Event 4769 for krbtgt).

- *Disproof:* KRBTGT rotated regularly, Protected Users group, Credential Guard enabled, AES-only Kerberos, PAC validation enforced
- *Evidence:* high_confidence — [adsecurity-golden-ticket](local://adsecurity-golden-ticket); [krbtgt-rotation](local://krbtgt-rotation); [mimikatz-golden-ticket](local://mimikatz-golden-ticket)

**Pass-the-Ticket injects stolen Kerberos TGT/TGS tickets into current session for authentication as another user**

PtT extracts Kerberos tickets (TGT for user, TGS for service) from LSASS memory and injects them into current logon session. Tools: Mimikatz sekurlsa::tickets /export, Rubeus dump /ptt, Kekeo tgt::ask / ptt. Silver Ticket (forged TGS) targets specific service with service account hash. Golden Ticket (forged TGT) targets domain with KRBTGT hash. Detection: Event ID 4624 logon type 9, 4672 special privileges, PAC validation failures. Mitigation: Protected Users, Credential Guard, KRBTGT rotation, PAC validation.

- *Disproof:* Credential Guard, Protected Users, KRBTGT rotated regularly, PAC validation enforced, AES-only Kerberos
- *Evidence:* high_confidence — [adsecurity-golden-silver](local://adsecurity-golden-silver); [kekeo-github](local://kekeo-github); [mimikatz-tickets](local://mimikatz-tickets)

**Unconstrained delegation allows compromised server to impersonate any user to any service for domain compromise**

Unconstrained delegation (TrustedForDelegation) allows a service to impersonate authenticated users to ANY other service. Attack: (1) Find computers/users with TrustedForDelegation (LDAP: userAccountControl & 524288), (2) Compromise delegated server (admin access), (3) Coerce high-value target (DC, admin) to authenticate to delegated server (PetitPotam, PrinterBug, RPC), (4) Extract forwarded TGT from LSASS on delegated server, (5) Use TGT for domain admin access. Tools: Rubeus monitor /dump, Mimikatz, PowerView Find-DomainUserDelegation. Detection: Event 4769 with forwarded TGT, delegation configuration changes (Event 4742). Mitigation: Remove unconstrained delegation, use constrained/resource-based delegation, protect delegated servers, monitor for delegation abuse.

- *Disproof:* Unconstrained delegation removed, constrained delegation configured, delegated servers hardened, delegation monitoring active
- *Evidence:* high_confidence — [harmj0y-delegation](local://harmj0y-delegation); [mitre-t1550-004](local://mitre-t1550-004); [petitpotam-delegation](local://petitpotam-delegation)

**Unconstrained delegation allows compromised server to impersonate any user to any service for domain compromise**

Unconstrained delegation (TrustedForDelegation) allows a service to impersonate authenticated users to ANY other service. Attack: (1) Find computers/users with TrustedForDelegation (LDAP: userAccountControl & 524288), (2) Compromise delegated server (admin access), (3) Coerce high-value target (DC, admin) to authenticate to delegated server (PetitPotam, PrinterBug, RPC), (4) Extract forwarded TGT from LSASS on delegated server, (5) Use TGT for domain admin access. Tools: Rubeus monitor /dump, Mimikatz, PowerView Find-DomainUserDelegation. Detection: Event 4769 with forwarded TGT, delegation configuration changes (Event 4742). Mitigation: Remove unconstrained delegation, use constrained/resource-based delegation, protect delegated servers, monitor for delegation abuse.

- *Disproof:* Unconstrained delegation removed, constrained delegation configured, delegated servers hardened, delegation monitoring active
- *Evidence:* high_confidence — [harmj0y-delegation](local://harmj0y-delegation); [mitre-t1550-004](local://mitre-t1550-004); [petitpotam-delegation](local://petitpotam-delegation)

**Overpass-the-Hash uses NTLM hash to request Kerberos TGT via PKINIT or RC4 for Kerberos authentication**

Overpass-the-Hash (PtH -> Kerberos) converts NTLM hash to Kerberos TGT. Attack: (1) Obtain NTLM hash (Mimikatz sekurlsa::logonpasswords, DCSync), (2) Request TGT using hash via Kerberos RC4-HMAC (Rubeus asktgt /user:X /rc4:HASH /ptt) or PKINIT with certificate, (3) Use TGT for Kerberos auth to services. Advantages over PtH: Works with Kerberos-only services, no NTLM downgrade needed. Tools: Rubeus asktgt /asktgs, Mimikatz sekurlsa::pth (with /kerberos). Detection: Event 4768 (TGT request) with RC4 encryption from unusual host, 4624 logon type 9. Mitigation: AES-only Kerberos (disable RC4), Protected Users, Credential Guard, strong passwords, monitor RC4 usage.

- *Disproof:* AES-only Kerberos enforced, RC4 disabled, Protected Users group, Credential Guard enabled, strong passwords
- *Evidence:* high_confidence — [adsecurity-overpass](local://adsecurity-overpass); [harmj0y-overpass](local://harmj0y-overpass); [mimikatz-pth-kerberos](local://mimikatz-pth-kerberos)

**Overpass-the-Hash uses NTLM hash to request Kerberos TGT via PKINIT or RC4 for Kerberos authentication**

Overpass-the-Hash (PtH -> Kerberos) converts NTLM hash to Kerberos TGT. Attack: (1) Obtain NTLM hash (Mimikatz sekurlsa::logonpasswords, DCSync), (2) Request TGT using hash via Kerberos RC4-HMAC (Rubeus asktgt /user:X /rc4:HASH /ptt) or PKINIT with certificate, (3) Use TGT for Kerberos auth to services. Advantages over PtH: Works with Kerberos-only services, no NTLM downgrade needed. Tools: Rubeus asktgt /asktgs, Mimikatz sekurlsa::pth (with /kerberos). Detection: Event 4768 (TGT request) with RC4 encryption from unusual host, 4624 logon type 9. Mitigation: AES-only Kerberos (disable RC4), Protected Users, Credential Guard, strong passwords, monitor RC4 usage.

- *Disproof:* AES-only Kerberos enforced, RC4 disabled, Protected Users group, Credential Guard enabled, strong passwords
- *Evidence:* high_confidence — [adsecurity-overpass](local://adsecurity-overpass); [harmj0y-overpass](local://harmj0y-overpass); [mimikatz-pth-kerberos](local://mimikatz-pth-kerberos)

**Constrained delegation with protocol transition allows service to impersonate users to specific services (S4U2Self/S4U2Proxy)**

Constrained delegation (TrustedToAuthForDelegation) with protocol transition allows service to obtain TGS for specific target services on behalf of any user. Attack: (1) Find accounts with msDS-AllowedToDelegateTo populated and protocol transition enabled, (2) Compromise delegated service account (hash extraction or code execution), (3) Use S4U2Self to get forwardable TGT for target user, (4) Use S4U2Proxy to get TGS for target service, (5) Access target service as target user. Tools: Rubeus s4u /user:target /impersonateuser:target /msdsspn:targetSPN /ptt, Kekeo tgs::s4u. Detection: S4U2Self/S4U2Proxy event anomalies, delegation config changes. Mitigation: Use resource-based constrained delegation (RBCD), limit msDS-AllowedToDelegateTo, protect service accounts, monitor S4U events.

- *Disproof:* Resource-based constrained delegation used, msDS-AllowedToDelegateTo limited, service accounts protected, S4U monitoring active
- *Evidence:* high_confidence — [harmj0y-constrained](local://harmj0y-constrained); [kekeo-s4u](local://kekeo-s4u); [mitre-t1550-004](local://mitre-t1550-004)

**Delegation enumeration via LDAP identifies unconstrained, constrained, and resource-based delegation for attack path mapping**

Delegation enumeration maps attack paths: (1) Unconstrained: userAccountControl & 524288 (TRUSTED_FOR_DELEGATION), (2) Constrained: msDS-AllowedToDelegateTo populated + TrustedToAuthForDelegation (userAccountControl & 1048576), (3) Protocol transition: msDS-AllowedToDelegateTo + TRUSTED_TO_AUTH_FOR_DELEGATION, (4) RBCD: msDS-AllowedToActOnBehalfOfOtherIdentity on target computer. Tools: PowerView Find-DomainUserDelegation, Find-DomainComputerDelegation, Get-DomainComputer -Properties msDS-AllowedToActOnBehalfOfOtherIdentity, BloodHound (delegation edges), LDAP queries. Detection: Delegation configuration changes (Events 4742, 5136). Mitigation: Regular delegation audits, remove unnecessary delegation, use RBCD, protect delegated accounts.

- *Disproof:* Delegation audited regularly, unnecessary delegation removed, RBCD used, delegated accounts protected
- *Evidence:* high_confidence — [adsecurity-delegation](local://adsecurity-delegation); [bloodhound-delegation](local://bloodhound-delegation); [harmj0y-delegation-enum](local://harmj0y-delegation-enum)

**Resource-based constrained delegation (RBCD) allows machine accounts to configure delegation for targeted service impersonation**

RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity) lets resource owners configure which principals can delegate to them. Attack: (1) Attacker has write access to target computer object (GenericAll, WriteProperty on msDS-AllowedToActOnBehalfOfOtherIdentity), (2) Create/modify computer account (MachineAccountQuota > 0), (3) Configure RBCD on target to allow attacker's computer account, (4) Use S4U2Self/S4U2Proxy via attacker's computer to impersonate any user to target service. Tools: PowerMad New-MachineAccount, Powerview Set-DomainRBCD, Rubeus s4u. Detection: msDS-AllowedToActOnBehalfOfOtherIdentity changes (Event 5136), new computer accounts. Mitigation: Limit MachineAccountQuota to 0, protect computer objects, monitor RBCD changes, use tiered admin model.

- *Disproof:* MachineAccountQuota=0, computer objects protected, RBCD changes monitored, tiered admin model enforced
- *Evidence:* high_confidence — [mitre-t1550-004](local://mitre-t1550-004); [powermad-github](local://powermad-github); [powerview-rbcd](local://powerview-rbcd)

**Silver Ticket forges Kerberos TGS for specific service using service account hash for targeted access**

Silver Ticket forges a Kerberos TGS for a specific service using the service account's hash. Requirements: (1) Service account NTLM/AES hash (extract via DCSync, Mimikatz, or Kerberoast crack), (2) Target service SPN, (3) Domain SID. Attack: (1) Extract service account hash, (2) Forge TGS with Mimikatz kerberos::golden /service:SPN /target:host or Rubeus silver, (3) Inject ticket, (4) Access specific service as any user. Unlike Golden Ticket, Silver Ticket only works for targeted service but doesn't require KRBTGT or domain admin. Detection: PAC validation failures for service, TGS anomalies (Event 4769). Mitigation: Strong service account passwords, gMSA, AES encryption, SPN hygiene, monitor 4769 for service accounts.

- *Disproof:* Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, PAC validation enforced
- *Evidence:* high_confidence — [adsecurity-silver-ticket](local://adsecurity-silver-ticket); [mimikatz-silver-ticket](local://mimikatz-silver-ticket); [mitre-t1558-002](local://mitre-t1558-002)

**Constrained delegation with protocol transition allows service to impersonate users to specific services (S4U2Self/S4U2Proxy)**

Constrained delegation (TrustedToAuthForDelegation) with protocol transition allows service to obtain TGS for specific target services on behalf of any user. Attack: (1) Find accounts with msDS-AllowedToDelegateTo populated and protocol transition enabled, (2) Compromise delegated service account (hash extraction or code execution), (3) Use S4U2Self to get forwardable TGT for target user, (4) Use S4U2Proxy to get TGS for target service, (5) Access target service as target user. Tools: Rubeus s4u /user:target /impersonateuser:target /msdsspn:targetSPN /ptt, Kekeo tgs::s4u. Detection: S4U2Self/S4U2Proxy event anomalies, delegation config changes. Mitigation: Use resource-based constrained delegation (RBCD), limit msDS-AllowedToDelegateTo, protect service accounts, monitor S4U events.

- *Disproof:* Resource-based constrained delegation used, msDS-AllowedToDelegateTo limited, service accounts protected, S4U monitoring active
- *Evidence:* high_confidence — [harmj0y-constrained](local://harmj0y-constrained); [kekeo-s4u](local://kekeo-s4u); [mitre-t1550-004](local://mitre-t1550-004)

**Delegation enumeration via LDAP identifies unconstrained, constrained, and resource-based delegation for attack path mapping**

Delegation enumeration maps attack paths: (1) Unconstrained: userAccountControl & 524288 (TRUSTED_FOR_DELEGATION), (2) Constrained: msDS-AllowedToDelegateTo populated + TrustedToAuthForDelegation (userAccountControl & 1048576), (3) Protocol transition: msDS-AllowedToDelegateTo + TRUSTED_TO_AUTH_FOR_DELEGATION, (4) RBCD: msDS-AllowedToActOnBehalfOfOtherIdentity on target computer. Tools: PowerView Find-DomainUserDelegation, Find-DomainComputerDelegation, Get-DomainComputer -Properties msDS-AllowedToActOnBehalfOfOtherIdentity, BloodHound (delegation edges), LDAP queries. Detection: Delegation configuration changes (Events 4742, 5136). Mitigation: Regular delegation audits, remove unnecessary delegation, use RBCD, protect delegated accounts.

- *Disproof:* Delegation audited regularly, unnecessary delegation removed, RBCD used, delegated accounts protected
- *Evidence:* high_confidence — [adsecurity-delegation](local://adsecurity-delegation); [bloodhound-delegation](local://bloodhound-delegation); [harmj0y-delegation-enum](local://harmj0y-delegation-enum)

**Resource-based constrained delegation (RBCD) allows machine accounts to configure delegation for targeted service impersonation**

RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity) lets resource owners configure which principals can delegate to them. Attack: (1) Attacker has write access to target computer object (GenericAll, WriteProperty on msDS-AllowedToActOnBehalfOfOtherIdentity), (2) Create/modify computer account (MachineAccountQuota > 0), (3) Configure RBCD on target to allow attacker's computer account, (4) Use S4U2Self/S4U2Proxy via attacker's computer to impersonate any user to target service. Tools: PowerMad New-MachineAccount, Powerview Set-DomainRBCD, Rubeus s4u. Detection: msDS-AllowedToActOnBehalfOfOtherIdentity changes (Event 5136), new computer accounts. Mitigation: Limit MachineAccountQuota to 0, protect computer objects, monitor RBCD changes, use tiered admin model.

- *Disproof:* MachineAccountQuota=0, computer objects protected, RBCD changes monitored, tiered admin model enforced
- *Evidence:* high_confidence — [mitre-t1550-004](local://mitre-t1550-004); [powermad-github](local://powermad-github); [powerview-rbcd](local://powerview-rbcd)

**Silver Ticket forges Kerberos TGS for specific service using service account hash for targeted access**

Silver Ticket forges a Kerberos TGS for a specific service using the service account's hash. Requirements: (1) Service account NTLM/AES hash (extract via DCSync, Mimikatz, or Kerberoast crack), (2) Target service SPN, (3) Domain SID. Attack: (1) Extract service account hash, (2) Forge TGS with Mimikatz kerberos::golden /service:SPN /target:host or Rubeus silver, (3) Inject ticket, (4) Access specific service as any user. Unlike Golden Ticket, Silver Ticket only works for targeted service but doesn't require KRBTGT or domain admin. Detection: PAC validation failures for service, TGS anomalies (Event 4769). Mitigation: Strong service account passwords, gMSA, AES encryption, SPN hygiene, monitor 4769 for service accounts.

- *Disproof:* Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, PAC validation enforced
- *Evidence:* high_confidence — [adsecurity-silver-ticket](local://adsecurity-silver-ticket); [mimikatz-silver-ticket](local://mimikatz-silver-ticket); [mitre-t1558-002](local://mitre-t1558-002)

**AS-REP Roasting with AES encryption (etype 18/17) requires hashcat -m 18200 for cracking; AES keys derived from password via PBKDF2**

Modern AD uses AES encryption for Kerberos (etype 18 AES256-CTS-HMAC-SHA1-96, etype 17 AES128-CTS-HMAC-SHA1-96). AS-REP Roasting extracts AES-encrypted AS-REP. Cracking: hashcat -m 18200 (Kerberos 5 AS-REP etype 18) or -m 18200 (etype 17). Key derivation: PBKDF2(HMAC-SHA1, password, salt, 4096 iterations). Salt = realm + principal name. AES keys harder to crack than RC4 but still vulnerable to weak passwords. Tools: hashcat, john (krb5asrep). Detection: Same as AS-REP roasting. Mitigation: Strong passwords (25+ chars), pre-auth enabled, monitor 4768.

- *Disproof:* Strong passwords, pre-authentication enforced, AES-only Kerberos, Kerberos logging monitored
- *Evidence:* high_confidence — [harmj0y-aes-kerberoast](local://harmj0y-aes-kerberoast); [hashcat-krb5asrep](local://hashcat-krb5asrep); [john-krb5asrep](local://john-krb5asrep)

**Kerberoasting with AES encryption (etype 18/17) requires hashcat -m 13100; service account AES keys derived via PBKDF2**

Kerberoasting extracts AES-encrypted TGS (etype 18 AES256, etype 17 AES128). Cracking: hashcat -m 13100 (Kerberos 5 TGS etype 18/17). Key derivation: PBKDF2(HMAC-SHA1, password, salt, 4096 iterations) where salt = realm + SPN. Service accounts with AES encryption still vulnerable if passwords weak. RC4 (etype 23) deprecated but still used; AES preferred. Tools: hashcat -m 13100, john (krb5tgs). Detection: Same as Kerberoasting (Event 4769). Mitigation: gMSA, 25+ char passwords, AES-only, SPN hygiene.

- *Disproof:* gMSA deployed, 25+ char service account passwords, AES-only Kerberos, SPN hygiene maintained
- *Evidence:* high_confidence — [harmj0y-aes-kerberoast](local://harmj0y-aes-kerberoast); [hashcat-krb5tgs](local://hashcat-krb5tgs); [john-krb5tgs](local://john-krb5tgs)

**AS-REP Roasting with AES encryption (etype 18/17) requires hashcat -m 18200 for cracking; AES keys derived from password via PBKDF2**

Modern AD uses AES encryption for Kerberos (etype 18 AES256-CTS-HMAC-SHA1-96, etype 17 AES128-CTS-HMAC-SHA1-96). AS-REP Roasting extracts AES-encrypted AS-REP. Cracking: hashcat -m 18200 (Kerberos 5 AS-REP etype 18) or -m 18200 (etype 17). Key derivation: PBKDF2(HMAC-SHA1, password, salt, 4096 iterations). Salt = realm + principal name. AES keys harder to crack than RC4 but still vulnerable to weak passwords. Tools: hashcat, john (krb5asrep). Detection: Same as AS-REP roasting. Mitigation: Strong passwords (25+ chars), pre-auth enabled, monitor 4768.

- *Disproof:* Strong passwords, pre-authentication enforced, AES-only Kerberos, Kerberos logging monitored
- *Evidence:* high_confidence — [harmj0y-aes-kerberoast](local://harmj0y-aes-kerberoast); [hashcat-krb5asrep](local://hashcat-krb5asrep); [john-krb5asrep](local://john-krb5asrep)

**Kerberoasting with AES encryption (etype 18/17) requires hashcat -m 13100; service account AES keys derived via PBKDF2**

Kerberoasting extracts AES-encrypted TGS (etype 18 AES256, etype 17 AES128). Cracking: hashcat -m 13100 (Kerberos 5 TGS etype 18/17). Key derivation: PBKDF2(HMAC-SHA1, password, salt, 4096 iterations) where salt = realm + SPN. Service accounts with AES encryption still vulnerable if passwords weak. RC4 (etype 23) deprecated but still used; AES preferred. Tools: hashcat -m 13100, john (krb5tgs). Detection: Same as Kerberoasting (Event 4769). Mitigation: gMSA, 25+ char passwords, AES-only, SPN hygiene.

- *Disproof:* gMSA deployed, 25+ char service account passwords, AES-only Kerberos, SPN hygiene maintained
- *Evidence:* high_confidence — [harmj0y-aes-kerberoast](local://harmj0y-aes-kerberoast); [hashcat-krb5tgs](local://hashcat-krb5tgs); [john-krb5tgs](local://john-krb5tgs)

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
