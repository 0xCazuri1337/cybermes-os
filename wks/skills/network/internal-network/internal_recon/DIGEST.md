<!-- GENERATED from db/wks.db — do not edit -->
# Internal Network Reconnaissance

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 6 items, 5 supported, 0 FP rules, 0 chains

An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.

**Aliases:** internal recon, internal reconnaissance, internal enumeration, host discovery, network mapping, subnet discovery, service enumeration, port scan

## Technique

- **Internal network discovery: ARP scanning, NetBIOS/LLMNR/NBT-NS enumeration, mDNS/DNS-SD, SNMP, SMB share enumeration, RPC endpoint mapping**  
  `high_confidence` · score 0.8625 · disproved by: Network segmentation, LLMNR/NBT-NS disabled, SNMPv3, SMB signing enforced, RPC filtered
  sources: <local://bloodhound-github> · <local://crackmapexec-github> · <local://mitre-t1018> · <local://mitre-t1040> · <local://responder-github>
- **Active Directory enumeration: user/group/computer enumeration, GPO analysis, trust mapping, ACL enumeration, delegation discovery**  
  `high_confidence` · score 0.835 · disproved by: Tiered admin, Protected Users group, delegation monitoring, ACL auditing, selective trusts
  sources: <local://bloodhound-ad-enum> · <local://mitre-t1069> · <local://mitre-t1482> · <local://powerview-github> · <local://windapsearch-github>
- **Credential access: LSASS dumping (comsvcs.dll, procdump, mimikatz), SAM/NTDS extraction, DPAPI, browser/credential manager, SSH keys, cloud metadata**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, LSASS PPL, Restricted Admin, DPAPI-NG, IMDSv2, MFA
  sources: <local://mimikatz-github> · <local://mitre-t1003> · <local://rubeus-github> · <local://secretsdump-github> · <local://sharpdpapi-github>
- **Lateral movement path discovery: SMB/WinRM/SSH/RDP access validation, Pass-the-Hash/Ticket, DCOM/WMI, SMB relay, printer bug, PetitPotam**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, Restricted Admin, SMB signing, EPA, WebDAV/Print Spooler disabled, tiered admin
  sources: <local://impacket-github> · <local://mitre-t1021> · <local://mitre-t1550> · <local://ntlmrelayx-github> · <local://petitpotam-github>
- **Privilege escalation path discovery: kernel exploits, service misconfigurations, DLL hijacking, token impersonation, AlwaysInstallElevated, UAC bypass, sudo/SUID**  
  `high_confidence` · score 0.835 · disproved by: Patch management, least privilege, service hardening, Credential Guard, Protected Users, tiered admin, container security
  sources: <local://bloodhound-privesc> · <local://gtfobins-github> · <local://lolbas-github> · <local://mitre-t1068> · <local://peas-github>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
