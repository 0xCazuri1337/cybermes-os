# Methodology — Internal Network Reconnaissance

> Derived from 5 verified items. Regenerate with `python -m wks.methodgen --class internal_recon --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Internal network discovery: ARP scanning, NetBIOS/LLMNR/NBT-NS enumeration, mDNS/DNS-SD, SNMP, SMB share enumeration, RPC endpoint mapping**

Internal network discovery enumerates hosts, services, and trust relationships inside a network perimeter. Techniques: (1) ARP scanning: arp-scan, netdiscover for Layer 2 host discovery; (2) NetBIOS/LLMNR/NBT-NS: nmap --script nbstat, nbtscan, Responder for name resolution poisoning; (3) mDNS/DNS-SD: avahi-browse, dns-sd for service discovery; (4) SNMP: snmpwalk, onesixtyone for community strings and system info; (5) SMB: smbclient, enum4linux, crackmapexec for shares, users, policies; (6) RPC: rpcdump.py, impacket for endpoint mapper and interface enumeration; (7) LDAP: ldapsearch, windapsearch for AD object enumeration. Tools: Nmap NSE scripts, CrackMapExec, BloodHound, enum4linux-ng, Responder. Mitigation: Network segmentation, disable LLMNR/NBT-NS, SNMP v3 only, SMB signing, RPC firewall rules.

- *Disproof:* Network segmentation, LLMNR/NBT-NS disabled, SNMPv3, SMB signing enforced, RPC filtered
- *Evidence:* high_confidence — [bloodhound-github](local://bloodhound-github); [crackmapexec-github](local://crackmapexec-github); [mitre-t1018](local://mitre-t1018)

**Active Directory enumeration: user/group/computer enumeration, GPO analysis, trust mapping, ACL enumeration, delegation discovery**

AD enumeration post-initial-access: (1) User enumeration: Get-ADUser, ldapsearch, windapsearch for SPNs, descriptions, lastlogon; (2) Group enumeration: nested groups, admin groups (Domain Admins, Enterprise Admins, Schema Admins, Backup Operators); (3) Computer enumeration: OS versions, unconstrained delegation, adminCount=1; (4) GPO: Get-GPO, gpresult for startup/shutdown scripts, restricted groups; (5) Trusts: Get-ADTrust for forest/external trusts, selective authentication; (6) ACLs: BloodHound SharpHound, Get-ObjectAcl for WriteDACL, WriteOwner, GenericAll; (7) Delegation: unconstrained, constrained, resource-based (rbcd) discovery. Tools: BloodHound/SharpHound, PowerView, ADModule, windapsearch, ldapdomaindump. Mitigation: Tiered administration, protected users group, delegation monitoring, ACL auditing, trust selectivity.

- *Disproof:* Tiered admin, Protected Users group, delegation monitoring, ACL auditing, selective trusts
- *Evidence:* high_confidence — [bloodhound-ad-enum](local://bloodhound-ad-enum); [mitre-t1069](local://mitre-t1069); [mitre-t1482](local://mitre-t1482)

**Credential access: LSASS dumping (comsvcs.dll, procdump, mimikatz), SAM/NTDS extraction, DPAPI, browser/credential manager, SSH keys, cloud metadata**

Credential access techniques: (1) LSASS: comsvcs.dll MiniDump, procdump -ma, mimikatz sekurlsa::logonpasswords, pypykatz; (2) SAM/NTDS: reg save HKLM\SAM, ntdsutil, secretsdump.py; (3) DPAPI: mimikatz dpapi::masterkey, dpapi::chrome, sharpdapi; (4) Browser: Chrome/Firefox SQLite decryption (dpapi); (5) Credential Manager: vaultcmd, mimikatz vault::list; (6) SSH: id_rsa, authorized_keys, known_hosts; (7) Cloud: IMDS (169.254.169.254), instance metadata, managed identities; (8) Kerberos: AS-REP roasting, Kerberoasting, ticket extraction. Tools: Mimikatz, pypykatz, secretsdump, SharpDPAPI, Rubeus, lazagne. Mitigation: Credential Guard, LSASS PPL, restricted admin, DPAPI-NG, cloud IMDSv2, MFA.

- *Disproof:* Credential Guard, LSASS PPL, Restricted Admin, DPAPI-NG, IMDSv2, MFA
- *Evidence:* high_confidence — [mimikatz-github](local://mimikatz-github); [mitre-t1003](local://mitre-t1003); [rubeus-github](local://rubeus-github)

**Lateral movement path discovery: SMB/WinRM/SSH/RDP access validation, Pass-the-Hash/Ticket, DCOM/WMI, SMB relay, printer bug, PetitPotam**

Lateral movement path validation: (1) SMB: psexec, smbexec, wmiexec, atexec with valid credentials; (2) WinRM: winrs, evil-winrm for PowerShell remoting; (3) SSH: key reuse, password spray; (4) RDP: credential reuse, restricted admin mode; (5) Pass-the-Hash: sekurlsa::pth, pth-winexe; (6) Pass-the-Ticket: kerberos::ptt, Rubeus ptt; (7) DCOM/WMI: COM object instantiation, WMI event subscription; (8) SMB Relay: ntlmrelayx, Responder multi-relay; (9) Printer Bug: SpoolSample, Rubeus printer; (10) PetitPotam: coercing authentication to attacker. Tools: CrackMapExec, impacket, Rubeus, ntlmrelayx, BloodHound. Mitigation: Credential Guard, Restricted Admin, SMB signing, EPA, disable WebDAV/Print Spooler, tiered admin.

- *Disproof:* Credential Guard, Restricted Admin, SMB signing, EPA, WebDAV/Print Spooler disabled, tiered admin
- *Evidence:* high_confidence — [impacket-github](local://impacket-github); [mitre-t1021](local://mitre-t1021); [mitre-t1550](local://mitre-t1550)

**Privilege escalation path discovery: kernel exploits, service misconfigurations, DLL hijacking, token impersonation, AlwaysInstallElevated, UAC bypass, sudo/SUID**

Privilege escalation enumeration: (1) Windows: kernel exploits (CVE-2021-1732, DirtyPipe), service binary path modification, unquoted service paths, DLL hijacking (PATH, phantom DLLs), token impersonation (PrintSpoofer, Potato), AlwaysInstallElevated, UAC bypass (fodhelper, eventvwr), scheduled tasks; (2) Linux: kernel exploits (DirtyCow, DirtyPipe), SUID binaries (GTFOBins), sudo -l misconfig, capabilities (getcap), cron jobs, PATH hijacking, LD_PRELOAD, container escape (Docker socket, runc); (3) AD: ACL abuse (WriteDACL, WriteOwner, GenericAll), delegation (unconstrained, RBCD), GPO abuse, adminSDHolder, DSRM, krbtgt. Tools: WinPEAS, LinPEAS, GTFOBins, LOLBAS, BloodHound, SharpHound. Mitigation: Patch management, least privilege, service hardening, Credential Guard, Protected Users, tiered admin, container security.

- *Disproof:* Patch management, least privilege, service hardening, Credential Guard, Protected Users, tiered admin, container security
- *Evidence:* high_confidence — [bloodhound-privesc](local://bloodhound-privesc); [gtfobins-github](local://gtfobins-github); [lolbas-github](local://lolbas-github)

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
