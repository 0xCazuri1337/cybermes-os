# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 33 (supported 25), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 05:17 — 135 diff lines
- items: 2 (supported 2), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -15,124 +15,22 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 33 items, 25 supported, 6 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 2 items, 2 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
 **Also called:** service enumeration, banner grabbing, service fingerprinting, version detection, fingerprinting
 
 
-## Recon signals (where to look)
-
-- A service enumeration signal is a banner grab response that identifies the service fingerprint, verified by comparing it against a baseline with no banner.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a banner signal from a service that is merely listening.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
-
 ## Techniques (what to change)
 
-- A full port scan with nmap -p- -sV identifies all 65535 ports and the services running on each, providing complete attack surface visibility.  _(merged 1 duplicate row(s))_
-  - **Disproof:** All 65535 ports are filtered by a firewall, or scan time constraints prevent full coverage.
-  - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
-- A service enumeration sweep verifies masscan-style discovery by comparing the open service listing against a baseline sweep where no ports respond.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a network sweep from an actual service listing.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
-- A service enumeration technique verifies service discovery by comparing port scan banner responses against a closed-port baseline.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a port scan from actual service enumeration with fingerprinting.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/book/man-briefoptions.html>
-- Banner grabbing connects to a service and reads its initial response, revealing service name, version, and OS hints.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The service sends no banner, or banners are stripped by a reverse proxy or load balancer.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
-- Common methods to acquire a listing of services include port, vulnerability, and wordlist scans, so a wordlist scan is a legitimate service discovery step before any exploit attempt.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the wordlist probes return no service identifications beyond the baseline banners and match the random-probe control, so the wordlist does not discover services The distinguishing check is the service identifications from the wordlist probes versus the identifications from the random non-dictionary probes If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-- Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
-- Nmap service version detection with -sV probes open ports to identify the running service and its version.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Ports are filtered or closed, or version detection returns no match for any service.
-  - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md>
-- Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- Third-party SMB servers may disable or not support SMB signing, so enumerating signing support across hosts identifies the unsigned population where session tampering is feasible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when all hosts in the set report signing required and the unsigned host list matches the non-SMB control, so no unsigned SMB population was identified The distinguishing check is the unsigned host list from the signing queries versus the host list from the non-SMB control probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-
-## Tests
-
-- A service enumeration test is proven when scanning identifies open ports on the victim, because each open port response proves a listening service.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the scan identifies no open ports and matches the closed-host control, so enumeration did not identify ports. The distinguishing check is the identified ports versus the baseline.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-- SMB signing verifies data integrity of the session, so a test that modifies a message in transit and observes whether the session rejects it proves whether signing operates.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the tampered message is accepted and the session completes identically to the baseline, so signing did not detect the modification The distinguishing check is the session rejection response for the tampered message versus the session completion response for the unmodified baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-- Service enumeration via port scan is proved by scanning ports and receiving open ports with service names in the scan output.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the port scan shows all ports closed or filtered and no service names are returned.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
-- Service version detection is proved by a version scan that returns the product and version for each open service port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the version scan returns only the port number with no product or version for any service.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-
-## Validation bar (how to prove it)
-
-- An RDP session is confirmed malicious only when the account's enumeration-derived RDP access rights and the origin of its credential both support the session; rights alone or a successful session alone are insufficient.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Proof the claim wrong would be a session where the account holds no enumerated RDP right to the destination yet the session succeeded, or one where the credential was legitimately issued to the operator but the session still carried a non-standard channel and created a forward -- in either case rights and credential origin would not have discriminated the finding, and channel plus process evidence would have to be the deciding signal.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
-- Where policy requires both outbound and inbound signing, a host that accepts unsigned sessions fails validation, so each host must be checked against the required direction combination.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when unsigned sessions are rejected in both directions on every host and match the fully signed baseline, so no host accepts unsigned traffic The distinguishing check is the session result for unsigned outbound and unsigned inbound probes versus the fully signed baseline session result If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-
-## False-positive rules (when to reject it)
-
-- An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The service listening on the port accepts unauthenticated requests, ships a default or well-known credential, or runs a version with a known exploitable CVE - in which case the open port is the delivery path for a real, demonstrable weakness and belongs in the report as such.
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.
-  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-
-## Variants
-
-- A service enumeration variant discovers services through multicast DNS, so a Bonjour mDNSResponder daemon that advertises a host's registered services lets an attacker enumerate them without scanning ports.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mDNS query returns no services and matches the empty baseline, showing no services are advertised.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html> · <https://www.rfc-editor.org/rfc/rfc6763.html>
-- A service enumeration variant lists services running on remote hosts through port and vulnerability scans, so a scan reveals which services are running and which may be vulnerable to remote exploitation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the scan lists no services on the target and matches the empty baseline, showing service enumeration does not reveal the services.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
-- Service banner enumeration is a variant where connecting to each open port and reading its banner enumerates the service and version on that port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when open ports return no banner and the service on each port cannot be identified from the response.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-- The Bonjour mDNSResponder daemon advertises a host registered services on the network, so an mDNS query is a passive service discovery that needs no port scan at all.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the mDNS query returns no service announcements and the list matches an empty baseline, so no services were advertised on the network The distinguishing check is the advertised service list from the mDNS query versus the service list from the direct port scan baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-- UDP service enumeration is a variant where UDP port scanning probes UDP services that do not respond to TCP scans.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when UDP probes to all ports return ICMP port unreachable and no UDP service responds.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
-- Within cloud environments adversaries attempt to discover services running on other cloud hosts, so service enumeration inside a cloud network must sweep peer hosts rather than only the local machine.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when peer hosts return no additional services beyond the local listing and match the isolated-host scan control, so no services were discovered on other cloud hosts The distinguishing check is the peer host service listing versus the isolated host service listing for the same probe set If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
-
-## Rejected before you report
-
-- **A banner that names a service proves the service is vulnerable**
-  - Killed by: the banner version was not listed in the advisory and no affected behaviour was observed, so the banner alone proved no vulnerability
-  - Rule: a service banner is not a vulnerability; require the named version to match an advisory and the affected behaviour to be observed
-- **An open port proves the service behind it is exploitable**
-  - Killed by: the service responded normally to the benign request and showed no anomalous behaviour, so the open port alone proved no exploitability
-  - Rule: an open port is not exploitability; require anomalous behaviour or a matched advisory before reporting an exploitable service
... (truncated)
```

## 2026-12-06 05:20 — 41 diff lines
- items: 7 (supported 7), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 2 items, 2 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 7 items, 7 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
@@ -25,12 +25,27 @@
 
 ## Techniques (what to change)
 
+- Authentication Enumeration: identify authentication mechanisms, user accounts, and credential policies via service-specific protocols  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disable null sessions, restrict LDAP anonymous bind, enable Kerberos pre-auth, strong SNMP community strings, disable user enumeration
+  - Sources: <local://asrep-roasting> · <local://kerberoasting> · <local://ldap-anon-bind>
+- Banner Grabbing: retrieve service version and configuration information from open ports via protocol-specific handshakes  _(merged 1 duplicate row(s))_
+  - **Disproof:** Banner obfuscation (ServerTokens Prod, ServerSignature Off), custom banners, honeypots, connection rate limiting
+  - Sources: <local://http-server-header> · <local://nmap-service-detection> · <local://owasp-fingerprinting>
 - Port Scanning: discover open ports and services via TCP SYN, connect, UDP, and stealth scans to map attack surface  _(merged 1 duplicate row(s))_
   - **Disproof:** Host firewalls, port knocking, rate limiting, network segmentation, honeypots
   - Sources: <local://masscan> · <local://nmap-port-scanning> · <local://rustscan>
+- Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement  _(merged 1 duplicate row(s))_
+  - **Disproof:** Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, monitoring for enumeration tools
+  - Sources: <local://bloodhound> · <local://mimikatz> · <local://powerview>
+- Protocol Fingerprinting: identify service implementations by analyzing protocol behavior anomalies and response patterns  _(merged 1 duplicate row(s))_
+  - **Disproof:** Traffic normalization, protocol compliance hardening, randomized responses, WAF/IPS with protocol validation
+  - Sources: <local://dns-fingerprinting> · <local://http-fingerprinting> · <local://ja3-tls>
 - SSL/TLS Analysis: analyze certificate details, cipher suites, protocol versions, and configuration weaknesses  _(merged 1 duplicate row(s))_
   - **Disproof:** TLS 1.2+, strong ciphers, HSTS, certificate pinning, OCSP stapling, short validity, automated renewal
   - Sources: <local://certificate-transparency> · <local://heartbleed> · <local://hsts>
+- Service Vulnerability Scanning: automated detection of known vulnerabilities in discovered services using signature-based and behavioral checks  _(merged 1 duplicate row(s))_
+  - **Disproof:** WAF/IPS with evasion detection, rate limiting, credential rotation, patch management, network segmentation
+  - Sources: <local://bluekeep-detection> · <local://cis-benchmarks> · <local://nmap-nse-vuln>
 
 
 ## Hunt procedure
```

## 2026-12-06 05:34 — 52 diff lines
- items: 14 (supported 13), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 7 items, 7 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 14 items, 13 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
@@ -31,6 +31,12 @@
 - Banner Grabbing: retrieve service version and configuration information from open ports via protocol-specific handshakes  _(merged 1 duplicate row(s))_
   - **Disproof:** Banner obfuscation (ServerTokens Prod, ServerSignature Off), custom banners, honeypots, connection rate limiting
   - Sources: <local://http-server-header> · <local://nmap-service-detection> · <local://owasp-fingerprinting>
+- Cloud Metadata Service Enumeration: query instance metadata services (IMDS) for credentials, roles, and network configuration  _(merged 1 duplicate row(s))_
+  - **Disproof:** Enforce IMDSv2, disable metadata service, restrict with IAM policies, network policies, metadata proxy, WAF SSRF rules
+  - Sources: <local://aws-imdsv2> · <local://azure-imds> · <local://gcp-metadata>
+- LDAP Enumeration: query directory services for users, groups, computers, trusts, and password policies  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disable anonymous bind, restrict LDAP access, LDAP signing, channel binding, monitor anomalous queries
+  - Sources: <local://bloodhound-ldap> · <local://ldap-anon-bind> · <local://ldap-signing>
 - Port Scanning: discover open ports and services via TCP SYN, connect, UDP, and stealth scans to map attack surface  _(merged 1 duplicate row(s))_
   - **Disproof:** Host firewalls, port knocking, rate limiting, network segmentation, honeypots
   - Sources: <local://masscan> · <local://nmap-port-scanning> · <local://rustscan>
@@ -40,12 +46,24 @@
 - Protocol Fingerprinting: identify service implementations by analyzing protocol behavior anomalies and response patterns  _(merged 1 duplicate row(s))_
   - **Disproof:** Traffic normalization, protocol compliance hardening, randomized responses, WAF/IPS with protocol validation
   - Sources: <local://dns-fingerprinting> · <local://http-fingerprinting> · <local://ja3-tls>
+- RDP Enumeration: identify RDP configuration, security settings, and exposed credentials via RDP protocol  _(merged 1 duplicate row(s))_
+  - **Disproof:** Enable NLA, restrict RDP via firewall/VPN, disable if unused, strong passwords, MFA, RD Gateway, patch vulnerabilities
+  - Sources: <local://bluekeep-detection> · <local://dejablue> · <local://nmap-rdp-scripts>
+- SMB Enumeration: enumerate shares, users, groups, policies, and domain information via SMB/RPC  _(merged 1 duplicate row(s))_
+  - **Disproof:** RestrictAnonymous=2, restrict RPC, SMB signing, disable SMBv1, strong passwords, account lockout, monitor auth events
+  - Sources: <local://crackmapexec> · <local://enum4linux-ng> · <local://null-session-restrict>
+- SNMP Enumeration: extract system information, user accounts, network interfaces, and configuration via SNMP community strings  _(merged 1 duplicate row(s))_
+  - **Disproof:** SNMPv3 authPriv only, strong community strings, restrict via ACL/VACM, disable if unused
+  - Sources: <local://onesixtyone> · <local://snmp-enum> · <local://snmpv3-security>
 - SSL/TLS Analysis: analyze certificate details, cipher suites, protocol versions, and configuration weaknesses  _(merged 1 duplicate row(s))_
   - **Disproof:** TLS 1.2+, strong ciphers, HSTS, certificate pinning, OCSP stapling, short validity, automated renewal
   - Sources: <local://certificate-transparency> · <local://heartbleed> · <local://hsts>
+- Service Version Detection: identify exact service versions and configurations via banner grabbing and protocol-specific probes  _(merged 1 duplicate row(s))_
+  - **Disproof:** Minimize banner info, custom banners, ServerTokens Off, honeypots, connection rate limiting
+  - Sources: <local://amap> · <local://banner-grabbing> · <local://nmap-service-detection>
 - Service Vulnerability Scanning: automated detection of known vulnerabilities in discovered services using signature-based and behavioral checks  _(merged 1 duplicate row(s))_
   - **Disproof:** WAF/IPS with evasion detection, rate limiting, credential rotation, patch management, network segmentation
-  - Sources: <local://bluekeep-detection> · <local://cis-benchmarks> · <local://nmap-nse-vuln>
+  - Sources: <local://bluekeep-detection> · <local://cis-benchmarks> · <local://eternalblue-detection>
 
 
 ## Hunt procedure
```

## 2026-12-06 09:40 — 21 diff lines
- items: 14 (supported 12), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 14 items, 13 supported, 0 FP rules, 0 chains
+> evidence: 14 items, 12 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -40,9 +40,6 @@
 - Port Scanning: discover open ports and services via TCP SYN, connect, UDP, and stealth scans to map attack surface  _(merged 1 duplicate row(s))_
   - **Disproof:** Host firewalls, port knocking, rate limiting, network segmentation, honeypots
   - Sources: <local://masscan> · <local://nmap-port-scanning> · <local://rustscan>
-- Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement  _(merged 1 duplicate row(s))_
-  - **Disproof:** Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, monitoring for enumeration tools
-  - Sources: <local://bloodhound> · <local://mimikatz> · <local://powerview>
 - Protocol Fingerprinting: identify service implementations by analyzing protocol behavior anomalies and response patterns  _(merged 1 duplicate row(s))_
   - **Disproof:** Traffic normalization, protocol compliance hardening, randomized responses, WAF/IPS with protocol validation
   - Sources: <local://dns-fingerprinting> · <local://http-fingerprinting> · <local://ja3-tls>
```

## 2026-12-06 11:07 — 24 diff lines
- items: 14 (supported 14), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 14 items, 12 supported, 0 FP rules, 0 chains
+> evidence: 14 items, 14 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -40,6 +40,12 @@
 - Port Scanning: discover open ports and services via TCP SYN, connect, UDP, and stealth scans to map attack surface  _(merged 1 duplicate row(s))_
   - **Disproof:** Host firewalls, port knocking, rate limiting, network segmentation, honeypots
   - Sources: <local://masscan> · <local://nmap-port-scanning> · <local://rustscan>
+- Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement  _(merged 1 duplicate row(s))_
+  - **Disproof:** Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, monitoring for enumeration tools
+  - Sources: <local://bloodhound> · <local://mimikatz> · <local://powerview>
+- Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement and privilege escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, EDR monitoring, network segmentation, least privilege
+  - Sources: <local://bloodhound> · <local://mimikatz> · <local://powerview>
 - Protocol Fingerprinting: identify service implementations by analyzing protocol behavior anomalies and response patterns  _(merged 1 duplicate row(s))_
   - **Disproof:** Traffic normalization, protocol compliance hardening, randomized responses, WAF/IPS with protocol validation
   - Sources: <local://dns-fingerprinting> · <local://http-fingerprinting> · <local://ja3-tls>
```
