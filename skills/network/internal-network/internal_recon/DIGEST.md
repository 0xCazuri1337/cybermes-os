<!-- GENERATED from db/wks.db — do not edit -->
# Internal Network Reconnaissance

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 25 items, 25 supported, 6 FP rules, 1 chains

An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.

**Aliases:** internal recon, internal reconnaissance, internal enumeration, host discovery, network mapping, subnet discovery, service enumeration, port scan

## Prerequisite

- **Hosts responding to ping do not prove the internal network is mapped, because mapping requires the hosts' services to be reachable, not merely the hosts themselves.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if only public services respond and internal services are unreachable; then ping mapped hosts but not the internal network.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>

## Signal

- **An internal reconnaissance signal is a subnet response that marks the internal network range, verified by comparing the route against the baseline private range.**  
  `high_confidence` · score 0.948 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a subnet signal from an internet-facing address.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **A burst of network enumeration utilities in short succession is the signal of internal reconnaissance, because legitimate administration rarely chains discovery tools.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every enumeration command belongs to a documented administrator's session; then the burst is administration, not reconnaissance.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>

## Technique

- **An internal service enumeration technique compares internal service responses against a baseline closed port to verify internal reconnaissance.**  
  `high_confidence` · score 0.948 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates port scanning activity from actual internal service enumeration.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **Adversaries list other systems by address or hostname to prepare lateral movement, because the listing reveals which hosts are worth targeting next.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the listing returns no other systems or every listed system is unreachable; then no movement target was discovered.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **An internal pivot reconnaissance technique verifies pivoting by comparing reachability to an internal host through the pivot against a direct baseline that fails.**  
  `high_confidence` · score 0.918 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates pivot capability from actual internal network reachability.
  sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.**  
  `high_confidence` · score 0.798 · disproved by: If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
  sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **Service enumeration with nmap -sV and -sC identifies running services and their versions on discovered internal hosts.**  
  `high_confidence` · score 0.784 · disproved by: All ports are filtered or closed, or service detection returns no version information.
  sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
- **If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **Internal host discovery begins with a ping sweep or ARP scan to enumerate live hosts on adjacent subnets before port scanning.**  
  `high_confidence` · score 0.748 · disproved by: No live hosts respond to ARP/ICMP, or host discovery is blocked by network segmentation and VLAN ACLs.
  sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
- **When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.**  
  `high_confidence` · score 0.748 · disproved by: No egress path exists from the compromised host, or proxying is blocked by egress filtering.
  sources: <https://hackersmanifest.com/internal-pentest/02-reconnaissance> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>

## Test

- **An internal network reconnaissance test verifies host discovery by comparing subnet probe responses against a baseline where no internal hosts respond.**  
  `high_confidence` · score 0.948 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a scanned subnet from actual internal host discovery.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **An internal reconnaissance test compares discovered hosts against hosts that actually respond, because a name that never resolves proves no reconnaissance succeeded.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if none of the discovered names resolve or respond; then the list alone mapped nothing and the test fails.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **Active reconnaissance scanning that gathers targeting information proves internal reconnaissance when scans from inside return internal hosts.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when an inside scan returns no additional hosts beyond the outside baseline, so no internal reconnaissance occurred. The distinguishing check is the inside scan hosts versus the baseline.
  sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
- **Internal reconnaissance that enumerates SMB, LDAP and Kerberos proves internal mapping when the enumeration returns internal services from inside.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when inside enumeration returns no services beyond the outside baseline, so no reconnaissance occurred. The distinguishing check is the inside enumeration versus the baseline.
  sources: <https://attack.mitre.org/tactics/TA0043/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
- **Internal reconnaissance via ping sweep is proved by sweeping an internal subnet with ICMP requests and receiving replies from live hosts.**  
  `high_confidence` · score 0.908 · disproved by: Refuted when the ping sweep returns no replies and the subnet hosts do not respond to ICMP, so no internal hosts are enumerated.
  sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.rfc-editor.org/rfc/rfc1918.html>

## Validation

- **A mapping validation requires internal services to actually be reachable, because host reachability alone does not map the internal network.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if internal services are unreachable on every mapped host; then the validation fails and no internal mapping is proven.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>

## Fp Rule

- **A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.879 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>

## Variant

- **The interface introspection variant maps a network through device commands such as show cdp neighbors and show arp, because interface tables list every connected host.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the device tables list only documented infrastructure connections; then no undocumented host was mapped through this variant.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
- **An active scanning variant of internal reconnaissance probes victim infrastructure via network traffic, because the scanner sends direct network probes to gather targeting information instead of passive observation.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when an active scan produces no probe traffic and no banners beyond the passive baseline, so no direct interaction occurred. The distinguishing check is the scan traffic versus the passive baseline.
  sources: <https://attack.mitre.org/tactics/TA0043/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
- **A network device CLI variant of internal reconnaissance uses Network Device CLI commands to gather detailed information about systems within a network, because device interfaces expose configuration and host data.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when low-privilege CLI commands return no system details while the administrator baseline succeeds, so the CLI did not disclose network information. The distinguishing check is the low-privilege CLI output versus the administrator baseline.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
- **A passive reconnaissance variant uses ARP discovery and DHCP monitoring to map internal hosts without sending scan probes, because passive traffic analysis reveals host addresses from existing network traffic.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when passive ARP and DHCP monitoring yields no host addresses beyond the baseline capture, so passive discovery did not map hosts. The distinguishing check is the passive host list versus the sweep baseline.
  sources: <https://attack.mitre.org/techniques/T1018/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>

## Bypass

- **Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing.**  
  `high_confidence` · score 0.808 · disproved by: If Sysmon or EDR process telemetry still captures the full rpcclient argument string when invoked through a socks proxy, the claim would be refuted.
  sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>

## Chain Link

- **A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never touched.**  
  `high_confidence` · score 0.8875 · disproved by: Refuted if the directory does not expose servicePrincipalName values to the enumerating principal, or if every SPN-bearing account has a password that offline cracking did not recover within the assessment window; without a recovered service-account secret the chain stops at enumeration.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## False-positive rules

- **Hypothesis:** A single native enumeration command observed on a host is evidence of attacker reconnaissance of the internal network.
  - **Invalidated by:** The identical command is part of the documented administrative routine and appears on managed hosts under their own credentials; no enumerated name is referenced by any subsequent authentication event, so nothing downstream consumed the output.
  - **Rule:** One enumeration command is dual use. Before reporting reconnaissance, show the same command in the admin baseline and show a downstream consumer - an authentication event, a connection, or a file access - that references an enumerated name. Absent the consumer you have an unproven telemetry signal.

- **Hypothesis:** Hosts responding to ping prove the internal network is mapped
  - **Invalidated by:** only the hosts' public services responded and their internal services were unreachable, so ping did not map the internal network
  - **Rule:** ping reachability is not network mapping; require internal services to actually be reachable before claiming internal reconnaissance

- **Hypothesis:** A list of internal host names proves internal reconnaissance succeeded
  - **Invalidated by:** none of the names resolved and the hosts did not respond, so the list alone did not map the internal network
  - **Rule:** a host name list is not reconnaissance until the hosts actually respond; verify live responses, not just names

- **Hypothesis:** A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.
  - **Invalidated by:** Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
  - **Rule:** A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.

## Related classes (via chains)

- `lateral_movement` Lateral Movement (1 chains)
- `info_disclosure` Information Disclosure (1 chains)
- `ad_enumeration` Active Directory Enumeration (1 chains)
