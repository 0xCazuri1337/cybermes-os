<!-- GENERATED from db/wks.db — do not edit -->
# Kerberos Authentication Weaknesses

> surface: `ad` · CWE: CWE-287 · OWASP: —
> maturity: **researching** — 26 items, 26 supported, 0 FP rules, 0 chains

Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.

**Aliases:** kerberoasting, kerberoast, asrep roasting, as-rep roasting, asreproasting, golden ticket, silver ticket, spn, service principal name, ticket forgery, tgs request, service ticket, krbtgt

## Technique

- **AS-REP Roasting extracts Kerberos AS-REP for users with pre-authentication disabled, enabling offline password cracking**  
  `high_confidence` · score 0.8625 · disproved by: Pre-authentication enforced for all users, AES-only encryption, strong password policy, Kerberos logging monitored
  sources: <local://harmj0y-asrep-roasting> · <local://impacket-getnpusers> · <local://kerbrute-github> · <local://mitre-t1558-004> · <local://rubeus-asreproast>
- **Kerberoasting extracts Kerberos TGS for SPNs, enabling offline cracking of service account passwords**  
  `high_confidence` · score 0.8625 · disproved by: Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, Kerberos logging monitored
  sources: <local://impacket-getuserspns> · <local://mitre-t1558-003> · <local://powerview-kerberoast> · <local://rubeus-kerberoast> · <local://tim-medin-kerberoast>
- **KrbRelayX relays Kerberos authentication (AP-REQ) to LDAP/HTTP for privilege escalation via RBCD configuration**  
  `high_confidence` · score 0.8625 · disproved by: LDAP signing/channel binding enforced, Kerberos relay mitigated, computer objects protected, MachineAccountQuota=0
  sources: <local://cube0x0-krblayx> · <local://krblayx-github> · <local://ldap-channel-binding> · <local://mitre-t1550-004> · <local://petitpotam-kerberos>
- **AS-REP Roasting extracts Kerberos AS-REP for users with pre-authentication disabled, enabling offline password cracking**  
  `high_confidence` · score 0.8625 · disproved by: Pre-authentication enforced for all users, AES-only encryption, strong password policy, Kerberos logging monitored
  sources: <local://harmj0y-asrep-roasting> · <local://impacket-getnpusers> · <local://kerbrute-github> · <local://mitre-t1558-004> · <local://rubeus-asreproast>
- **Kerberoasting extracts Kerberos TGS for SPNs, enabling offline cracking of service account passwords**  
  `high_confidence` · score 0.8625 · disproved by: Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, Kerberos logging monitored
  sources: <local://impacket-getuserspns> · <local://mitre-t1558-003> · <local://powerview-kerberoast> · <local://rubeus-kerberoast> · <local://tim-medin-kerberoast>
- **KrbRelayX relays Kerberos authentication (AP-REQ) to LDAP/HTTP for privilege escalation via RBCD configuration**  
  `high_confidence` · score 0.8625 · disproved by: LDAP signing/channel binding enforced, Kerberos relay mitigated, computer objects protected, MachineAccountQuota=0
  sources: <local://cube0x0-krblayx> · <local://krblayx-github> · <local://ldap-channel-binding> · <local://mitre-t1550-004> · <local://petitpotam-kerberos>
- **Golden Ticket forges Kerberos TGT using KRBTGT hash for domain-wide persistence as any user**  
  `high_confidence` · score 0.835 · disproved by: KRBTGT rotated regularly, Protected Users group, Credential Guard enabled, AES-only Kerberos, PAC validation enforced
  sources: <local://adsecurity-golden-ticket> · <local://krbtgt-rotation> · <local://mimikatz-golden-ticket> · <local://mitre-t1558-001> · <local://rubeus-golden-ticket>
- **Pass-the-Ticket injects stolen Kerberos TGT/TGS tickets into current session for authentication as another user**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, Protected Users, KRBTGT rotated regularly, PAC validation enforced, AES-only Kerberos
  sources: <local://adsecurity-golden-silver> · <local://kekeo-github> · <local://mimikatz-tickets> · <local://mitre-t1550-003> · <local://rubeus-github>
- **Golden Ticket forges Kerberos TGT using KRBTGT hash for domain-wide persistence as any user**  
  `high_confidence` · score 0.835 · disproved by: KRBTGT rotated regularly, Protected Users group, Credential Guard enabled, AES-only Kerberos, PAC validation enforced
  sources: <local://adsecurity-golden-ticket> · <local://krbtgt-rotation> · <local://mimikatz-golden-ticket> · <local://mitre-t1558-001> · <local://rubeus-golden-ticket>
- **Pass-the-Ticket injects stolen Kerberos TGT/TGS tickets into current session for authentication as another user**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, Protected Users, KRBTGT rotated regularly, PAC validation enforced, AES-only Kerberos
  sources: <local://adsecurity-golden-silver> · <local://kekeo-github> · <local://mimikatz-tickets> · <local://mitre-t1550-003> · <local://rubeus-github>
- **Unconstrained delegation allows compromised server to impersonate any user to any service for domain compromise**  
  `high_confidence` · score 0.835 · disproved by: Unconstrained delegation removed, constrained delegation configured, delegated servers hardened, delegation monitoring active
  sources: <local://harmj0y-delegation> · <local://mitre-t1550-004> · <local://petitpotam-delegation> · <local://powerview-delegation> · <local://rubeus-delegation>
- **Unconstrained delegation allows compromised server to impersonate any user to any service for domain compromise**  
  `high_confidence` · score 0.835 · disproved by: Unconstrained delegation removed, constrained delegation configured, delegated servers hardened, delegation monitoring active
  sources: <local://harmj0y-delegation> · <local://mitre-t1550-004> · <local://petitpotam-delegation> · <local://powerview-delegation> · <local://rubeus-delegation>
- **Overpass-the-Hash uses NTLM hash to request Kerberos TGT via PKINIT or RC4 for Kerberos authentication**  
  `high_confidence` · score 0.8265 · disproved by: AES-only Kerberos enforced, RC4 disabled, Protected Users group, Credential Guard enabled, strong passwords
  sources: <local://adsecurity-overpass> · <local://harmj0y-overpass> · <local://mimikatz-pth-kerberos> · <local://mitre-t1550-002> · <local://rubeus-overpass>
- **Overpass-the-Hash uses NTLM hash to request Kerberos TGT via PKINIT or RC4 for Kerberos authentication**  
  `high_confidence` · score 0.8265 · disproved by: AES-only Kerberos enforced, RC4 disabled, Protected Users group, Credential Guard enabled, strong passwords
  sources: <local://adsecurity-overpass> · <local://harmj0y-overpass> · <local://mimikatz-pth-kerberos> · <local://mitre-t1550-002> · <local://rubeus-overpass>
- **Constrained delegation with protocol transition allows service to impersonate users to specific services (S4U2Self/S4U2Proxy)**  
  `high_confidence` · score 0.799 · disproved by: Resource-based constrained delegation used, msDS-AllowedToDelegateTo limited, service accounts protected, S4U monitoring active
  sources: <local://harmj0y-constrained> · <local://kekeo-s4u> · <local://mitre-t1550-004> · <local://ms-constrained-delegation> · <local://rubeus-s4u>
- **Delegation enumeration via LDAP identifies unconstrained, constrained, and resource-based delegation for attack path mapping**  
  `high_confidence` · score 0.799 · disproved by: Delegation audited regularly, unnecessary delegation removed, RBCD used, delegated accounts protected
  sources: <local://adsecurity-delegation> · <local://bloodhound-delegation> · <local://harmj0y-delegation-enum> · <local://mitre-t1550-004> · <local://powerview-delegation>
- **Resource-based constrained delegation (RBCD) allows machine accounts to configure delegation for targeted service impersonation**  
  `high_confidence` · score 0.799 · disproved by: MachineAccountQuota=0, computer objects protected, RBCD changes monitored, tiered admin model enforced
  sources: <local://mitre-t1550-004> · <local://powermad-github> · <local://powerview-rbcd> · <local://rubeus-rbcd> · <local://willschroeder-rbcd>
- **Silver Ticket forges Kerberos TGS for specific service using service account hash for targeted access**  
  `high_confidence` · score 0.799 · disproved by: Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, PAC validation enforced
  sources: <local://adsecurity-silver-ticket> · <local://mimikatz-silver-ticket> · <local://mitre-t1558-002> · <local://rubeus-silver-ticket> · <local://sean-metcalf-silver-ticket>
- **Constrained delegation with protocol transition allows service to impersonate users to specific services (S4U2Self/S4U2Proxy)**  
  `high_confidence` · score 0.799 · disproved by: Resource-based constrained delegation used, msDS-AllowedToDelegateTo limited, service accounts protected, S4U monitoring active
  sources: <local://harmj0y-constrained> · <local://kekeo-s4u> · <local://mitre-t1550-004> · <local://ms-constrained-delegation> · <local://rubeus-s4u>
- **Delegation enumeration via LDAP identifies unconstrained, constrained, and resource-based delegation for attack path mapping**  
  `high_confidence` · score 0.799 · disproved by: Delegation audited regularly, unnecessary delegation removed, RBCD used, delegated accounts protected
  sources: <local://adsecurity-delegation> · <local://bloodhound-delegation> · <local://harmj0y-delegation-enum> · <local://mitre-t1550-004> · <local://powerview-delegation>
- **Resource-based constrained delegation (RBCD) allows machine accounts to configure delegation for targeted service impersonation**  
  `high_confidence` · score 0.799 · disproved by: MachineAccountQuota=0, computer objects protected, RBCD changes monitored, tiered admin model enforced
  sources: <local://mitre-t1550-004> · <local://powermad-github> · <local://powerview-rbcd> · <local://rubeus-rbcd> · <local://willschroeder-rbcd>
- **Silver Ticket forges Kerberos TGS for specific service using service account hash for targeted access**  
  `high_confidence` · score 0.799 · disproved by: Strong service account passwords, gMSA deployed, AES-only encryption, SPN hygiene maintained, PAC validation enforced
  sources: <local://adsecurity-silver-ticket> · <local://mimikatz-silver-ticket> · <local://mitre-t1558-002> · <local://rubeus-silver-ticket> · <local://sean-metcalf-silver-ticket>
- **AS-REP Roasting with AES encryption (etype 18/17) requires hashcat -m 18200 for cracking; AES keys derived from password via PBKDF2**  
  `high_confidence` · score 0.763 · disproved by: Strong passwords, pre-authentication enforced, AES-only Kerberos, Kerberos logging monitored
  sources: <local://harmj0y-aes-kerberoast> · <local://hashcat-krb5asrep> · <local://john-krb5asrep> · <local://mitre-t1558-004> · <local://rfc3962-aes>
- **Kerberoasting with AES encryption (etype 18/17) requires hashcat -m 13100; service account AES keys derived via PBKDF2**  
  `high_confidence` · score 0.763 · disproved by: gMSA deployed, 25+ char service account passwords, AES-only Kerberos, SPN hygiene maintained
  sources: <local://harmj0y-aes-kerberoast> · <local://hashcat-krb5tgs> · <local://john-krb5tgs> · <local://mitre-t1558-003> · <local://rfc3962-aes>
- **AS-REP Roasting with AES encryption (etype 18/17) requires hashcat -m 18200 for cracking; AES keys derived from password via PBKDF2**  
  `high_confidence` · score 0.763 · disproved by: Strong passwords, pre-authentication enforced, AES-only Kerberos, Kerberos logging monitored
  sources: <local://harmj0y-aes-kerberoast> · <local://hashcat-krb5asrep> · <local://john-krb5asrep> · <local://mitre-t1558-004> · <local://rfc3962-aes>
- **Kerberoasting with AES encryption (etype 18/17) requires hashcat -m 13100; service account AES keys derived via PBKDF2**  
  `high_confidence` · score 0.763 · disproved by: gMSA deployed, 25+ char service account passwords, AES-only Kerberos, SPN hygiene maintained
  sources: <local://harmj0y-aes-kerberoast> · <local://hashcat-krb5tgs> · <local://john-krb5tgs> · <local://mitre-t1558-003> · <local://rfc3962-aes>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
