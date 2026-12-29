# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 26 (supported 25), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 03:56 — 150 diff lines
- items: 5 (supported 3), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -15,136 +15,25 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 26 items, 25 supported, 6 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 3 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
 **Also called:** internal recon, internal reconnaissance, internal enumeration, host discovery, network mapping, subnet discovery, service enumeration, port scan
 
 
-## Prerequisites (do not start without these)
-
-- Hosts responding to ping do not prove the internal network is mapped, because mapping requires the hosts' services to be reachable, not merely the hosts themselves.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if only public services respond and internal services are unreachable; then ping mapped hosts but not the internal network.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-
-## Recon signals (where to look)
-
-- A burst of network enumeration utilities in short succession is the signal of internal reconnaissance, because legitimate administration rarely chains discovery tools.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every enumeration command belongs to a documented administrator's session; then the burst is administration, not reconnaissance.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-- An internal reconnaissance signal is a subnet response that marks the internal network range, verified by comparing the route against the baseline private range.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a subnet signal from an internet-facing address.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-
 ## Techniques (what to change)
 
-- Adversaries list other systems by address or hostname to prepare lateral movement, because the listing reveals which hosts are worth targeting next.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the listing returns no other systems or every listed system is unreachable; then no movement target was discovered.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-- An internal pivot reconnaissance technique verifies pivoting by comparing reachability to an internal host through the pivot against a direct baseline that fails.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates pivot capability from actual internal network reachability.
-  - Sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
-- An internal service enumeration technique compares internal service responses against a baseline closed port to verify internal reconnaissance.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates port scanning activity from actual internal service enumeration.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Internal host discovery begins with a ping sweep or ARP scan to enumerate live hosts on adjacent subnets before port scanning.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No live hosts respond to ARP/ICMP, or host discovery is blocked by network segmentation and VLAN ACLs.
-  - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
-- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
-  - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-- Service enumeration with nmap -sV and -sC identifies running services and their versions on discovered internal hosts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** All ports are filtered or closed, or service detection returns no version information.
-  - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
-- When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No egress path exists from the compromised host, or proxying is blocked by egress filtering.
-  - Sources: <https://hackersmanifest.com/internal-pentest/02-reconnaissance> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
-
-## Tests
-
-- Active reconnaissance scanning that gathers targeting information proves internal reconnaissance when scans from inside return internal hosts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an inside scan returns no additional hosts beyond the outside baseline, so no internal reconnaissance occurred. The distinguishing check is the inside scan hosts versus the baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
-- An internal network reconnaissance test verifies host discovery by comparing subnet probe responses against a baseline where no internal hosts respond.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a scanned subnet from actual internal host discovery.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- An internal reconnaissance test compares discovered hosts against hosts that actually respond, because a name that never resolves proves no reconnaissance succeeded.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if none of the discovered names resolve or respond; then the list alone mapped nothing and the test fails.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-- Internal reconnaissance that enumerates SMB, LDAP and Kerberos proves internal mapping when the enumeration returns internal services from inside.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when inside enumeration returns no services beyond the outside baseline, so no reconnaissance occurred. The distinguishing check is the inside enumeration versus the baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
-- Internal reconnaissance via ping sweep is proved by sweeping an internal subnet with ICMP requests and receiving replies from live hosts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the ping sweep returns no replies and the subnet hosts do not respond to ICMP, so no internal hosts are enumerated.
-  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-
-## Validation bar (how to prove it)
-
-- A mapping validation requires internal services to actually be reachable, because host reachability alone does not map the internal network.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if internal services are unreachable on every mapped host; then the validation fails and no internal mapping is proven.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-
-## False-positive rules (when to reject it)
-
-- A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>
-
-## Variants
-
-- A network device CLI variant of internal reconnaissance uses Network Device CLI commands to gather detailed information about systems within a network, because device interfaces expose configuration and host data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when low-privilege CLI commands return no system details while the administrator baseline succeeds, so the CLI did not disclose network information. The distinguishing check is the low-privilege CLI output versus the administrator baseline.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
-- A passive reconnaissance variant uses ARP discovery and DHCP monitoring to map internal hosts without sending scan probes, because passive traffic analysis reveals host addresses from existing network traffic.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when passive ARP and DHCP monitoring yields no host addresses beyond the baseline capture, so passive discovery did not map hosts. The distinguishing check is the passive host list versus the sweep baseline.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
-- An active scanning variant of internal reconnaissance probes victim infrastructure via network traffic, because the scanner sends direct network probes to gather targeting information instead of passive observation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an active scan produces no probe traffic and no banners beyond the passive baseline, so no direct interaction occurred. The distinguishing check is the scan traffic versus the passive baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
-- The interface introspection variant maps a network through device commands such as show cdp neighbors and show arp, because interface tables list every connected host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the device tables list only documented infrastructure connections; then no undocumented host was mapped through this variant.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-
-## Defence bypasses
-
-- Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If Sysmon or EDR process telemetry still captures the full rpcclient argument string when invoked through a socks proxy, the claim would be refuted.
-  - Sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>
-
-## Chaining opportunities
-
-- A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never touched.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the directory does not expose servicePrincipalName values to the enumerating principal, or if every SPN-bearing account has a password that offline cracking did not recover within the assessment window; without a recovered service-account secret the chain stops at enumeration.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
-
-## Rejected before you report
-
... (truncated)
```

## 2026-12-06 04:00 — 32 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 5 items, 3 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -28,12 +28,18 @@
 - Active Directory enumeration: user/group/computer enumeration, GPO analysis, trust mapping, ACL enumeration, delegation discovery  _(merged 1 duplicate row(s))_
   - **Disproof:** Tiered admin, Protected Users group, delegation monitoring, ACL auditing, selective trusts
   - Sources: <local://bloodhound-ad-enum> · <local://mitre-t1069> · <local://mitre-t1482>
+- Credential access: LSASS dumping (comsvcs.dll, procdump, mimikatz), SAM/NTDS extraction, DPAPI, browser/credential manager, SSH keys, cloud metadata  _(merged 1 duplicate row(s))_
+  - **Disproof:** Credential Guard, LSASS PPL, Restricted Admin, DPAPI-NG, IMDSv2, MFA
+  - Sources: <local://mimikatz-github> · <local://mitre-t1003> · <local://rubeus-github>
 - Internal network discovery: ARP scanning, NetBIOS/LLMNR/NBT-NS enumeration, mDNS/DNS-SD, SNMP, SMB share enumeration, RPC endpoint mapping  _(merged 1 duplicate row(s))_
   - **Disproof:** Network segmentation, LLMNR/NBT-NS disabled, SNMPv3, SMB signing enforced, RPC filtered
   - Sources: <local://bloodhound-github> · <local://crackmapexec-github> · <local://mitre-t1018>
 - Lateral movement path discovery: SMB/WinRM/SSH/RDP access validation, Pass-the-Hash/Ticket, DCOM/WMI, SMB relay, printer bug, PetitPotam  _(merged 1 duplicate row(s))_
   - **Disproof:** Credential Guard, Restricted Admin, SMB signing, EPA, WebDAV/Print Spooler disabled, tiered admin
   - Sources: <local://impacket-github> · <local://mitre-t1021> · <local://mitre-t1550>
+- Privilege escalation path discovery: kernel exploits, service misconfigurations, DLL hijacking, token impersonation, AlwaysInstallElevated, UAC bypass, sudo/SUID  _(merged 1 duplicate row(s))_
+  - **Disproof:** Patch management, least privilege, service hardening, Credential Guard, Protected Users, tiered admin, container security
+  - Sources: <local://bloodhound-privesc> · <local://gtfobins-github> · <local://lolbas-github>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:39 — 11 diff lines
- items: 6 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> evidence: 6 items, 5 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
```
