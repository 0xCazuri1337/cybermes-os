<!-- GENERATED from db/wks.db — do not edit -->
# Service Enumeration and Fingerprinting

## Definition

A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.

- **CWE:** CWE-200
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["service enumeration", "banner grabbing", "service fingerprinting", "version detection", "fingerprinting"]

Canonical home for `service_enumeration`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A service enumeration signal is a banner grab response that identifies the service fingerprint, verified by comparing it against a baseline with no banner.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the banner and compare against a baseline that returns no banner; verify the signal only when the banner discloses the service. Replay the probe to confirm.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a banner signal from a service that is merely listening.

**A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.**

Derived from service_enumeration.fp_rule.open_port_alone_is_not_a_finding, which states the boundary for this class. The observation above is what a report must contain to be believed: an artifact the reviewer can re-check, not a claim the hunter asserts. A finding without it is an assertion.

*Disproof:* Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.

## Exploitation

**As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.**

to potential cyber attacks due to vulnerabilities or weaknesses within an organization's CPS environment. Due to a growing attack surface, critical infrastructure organizations have been left with various points of exposure that an adversary can exploit. These entry points may lead to an attacker gaining unauthorized access, disrupting essential services, or causing various other forms of harm.  As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited. The ultimate goal of exposure management is to reduce an organization's exposure or attack surface by locating vulnerabilities within their critical environment in order to minimize risk. Why is Exposure Management Important?  Exposure management is essential for critical infrastructure organizations to implement because the cybersecurity landscape is incredibly dynamic — with new vulnerabilities

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".

**Utilizing this method alone has caused often-already overburdened personnel responsible for managing OT vulnerabilities to waste resources prioritizing those that are not exploitable or will not ever be exploited.**

hat render them nearly invisible to traditional security tools. With a lack of asset data, organizations will suffer from significant context gaps that hinder prioritization and remediation decisions.   Prioritization Challenges: Traditionally, standard solutions and conventional wisdom guide prioritization based on the Common Vulnerability Scoring System (CVSS) , not based on exploit likelihood. Utilizing this method alone has caused often-already overburdened personnel responsible for managing OT vulnerabilities to waste resources prioritizing those that are not exploitable or will not ever be exploited. Patch Management Complexity: CPS environments tend to have low or no tolerance for downtime due to the production processes they support. As a result, maintenance windows are a rarity. This leaves systems especially vulnerable to risk as attacks exploiting known exposures could have been prevented.  Use of Standard Solutions: CPS risk scores generated by standard solutions tend to be highly misle

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Utilizing this method alone has caused often-already overburdened personnel responsible fo".

**Comprehensive device discovery will allow them to fully understand the attack surface and any exploitable entry points.**

outside of IT, such as IoT, OT, and medical devices. This includes prioritizing the most business critical assets and grouping them by process criticality in order to account for operational outcomes when prioritizing security controls.  Asset Discovery: Once scoping is completed, organizations must then begin to discover the CPS assets within their environment and determine their risk profiles. Comprehensive device discovery will allow them to fully understand the attack surface and any exploitable entry points. In an era where new devices and assets are constantly being added to critical environments, the importance of maintaining an up-to-date asset inventory cannot be overstated. According to this Juniper Research Study , they predict that there will be an estimated 83 billion IoT connected devices in critical infrastructure by the end of this year. This statistic emphasizes the growing attack surface

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Comprehensive device discovery will allow them to fully understand the attack surface and ".

**Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react.**

e identified and blindspots are uncovered, organizations should then prioritize the most important vulnerabilities based on potential impact. Once the attack surface is mapped, this can be done with the use of a standardized formula for calculating device risk. This will enable better decision making for prioritization and also help your organization measure and track risk remediation over time.  Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react. If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files. They may even need additional discovery tactics such as active scanning techniques or may need to consult with an original equipment manufacturer (OEM) to validate risk assessments and enable proper remediation te

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Threat Validation and Stress Testing:   During the validation stage, organizations should ".

**If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files.**

ardized formula for calculating device risk. This will enable better decision making for prioritization and also help your organization measure and track risk remediation over time.  Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react. If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files. They may even need additional discovery tactics such as active scanning techniques or may need to consult with an original equipment manufacturer (OEM) to validate risk assessments and enable proper remediation techniques.  Process Mobilization: A final consideration for strong exposure management is to understand what solutions support true mobilization of your CPS cybersecurity program. Full mo

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If an exploit is not published, organizations may need to investigate via other means incl".

**As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.**

to potential cyber attacks due to vulnerabilities or weaknesses within an organization's CPS environment. Due to a growing attack surface, critical infrastructure organizations have been left with various points of exposure that an adversary can exploit. These entry points may lead to an attacker gaining unauthorized access, disrupting essential services, or causing various other forms of harm.  As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited. The ultimate goal of exposure management is to reduce an organization's exposure or attack surface by locating vulnerabilities within their critical environment in order to minimize risk. Why is Exposure Management Important?  Exposure management is essential for critical infrastructure organizations to implement because the cybersecurity landscape is incredibly dynamic — with new vulnerabilities

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".

**Comprehensive device discovery will allow them to fully understand the attack surface and any exploitable entry points.**

outside of IT, such as IoT, OT, and medical devices. This includes prioritizing the most business critical assets and grouping them by process criticality in order to account for operational outcomes when prioritizing security controls.  Asset Discovery: Once scoping is completed, organizations must then begin to discover the CPS assets within their environment and determine their risk profiles. Comprehensive device discovery will allow them to fully understand the attack surface and any exploitable entry points. In an era where new devices and assets are constantly being added to critical environments, the importance of maintaining an up-to-date asset inventory cannot be overstated. According to this Juniper Research Study , they predict that there will be an estimated 83 billion IoT connected devices in critical infrastructure by the end of this year. This statistic emphasizes the growing attack surface

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Comprehensive device discovery will allow them to fully understand the attack surface and ".

**Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react.**

e identified and blindspots are uncovered, organizations should then prioritize the most important vulnerabilities based on potential impact. Once the attack surface is mapped, this can be done with the use of a standardized formula for calculating device risk. This will enable better decision making for prioritization and also help your organization measure and track risk remediation over time.  Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react. If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files. They may even need additional discovery tactics such as active scanning techniques or may need to consult with an original equipment manufacturer (OEM) to validate risk assessments and enable proper remediation te

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Threat Validation and Stress Testing:   During the validation stage, organizations should ".

**If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files.**

ardized formula for calculating device risk. This will enable better decision making for prioritization and also help your organization measure and track risk remediation over time.  Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react. If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files. They may even need additional discovery tactics such as active scanning techniques or may need to consult with an original equipment manufacturer (OEM) to validate risk assessments and enable proper remediation techniques.  Process Mobilization: A final consideration for strong exposure management is to understand what solutions support true mobilization of your CPS cybersecurity program. Full mo

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If an exploit is not published, organizations may need to investigate via other means incl".

**Utilizing this method alone has caused often-already overburdened personnel responsible for managing OT vulnerabilities to waste resources prioritizing those that are not exploitable or will not ever be exploited.**

hat render them nearly invisible to traditional security tools. With a lack of asset data, organizations will suffer from significant context gaps that hinder prioritization and remediation decisions.   Prioritization Challenges: Traditionally, standard solutions and conventional wisdom guide prioritization based on the Common Vulnerability Scoring System (CVSS) , not based on exploit likelihood. Utilizing this method alone has caused often-already overburdened personnel responsible for managing OT vulnerabilities to waste resources prioritizing those that are not exploitable or will not ever be exploited. Patch Management Complexity: CPS environments tend to have low or no tolerance for downtime due to the production processes they support. As a result, maintenance windows are a rarity. This leaves systems especially vulnerable to risk as attacks exploiting known exposures could have been prevented.  Use of Standard Solutions: CPS risk scores generated by standard solutions tend to be highly misle

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Utilizing this method alone has caused often-already overburdened personnel responsible fo".

**Banner grabbing connects to a service and reads its initial response, revealing service name, version, and OS hints.**

Many services send a banner on connection. Nmap captures banners automatically with -sV --script=banner. Manual grabbing uses nc to connect to a port and read the response. Banners often leak version strings and configuration details useful for fingerprinting and vulnerability matching.

*Disproof:* The service sends no banner, or banners are stripped by a reverse proxy or load balancer.

**A full port scan with nmap -p- -sV identifies all 65535 ports and the services running on each, providing complete attack surface visibility.**

Scanning all ports with -p- followed by -sV ensures no service on a non-standard port is missed. Verbose mode (-v) shows open ports as they are found, allowing real-time analysis. This is slower but necessary for thorough internal reconnaissance.

*Disproof:* All 65535 ports are filtered by a firewall, or scan time constraints prevent full coverage.

**Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.**

Enumeration is a selection step, not an end. The scan output — open ports, service banners, OS fingerprints — is what tells you whether NTLM relay, SMB signing, WinRM or an exposed RDP listener is a candidate at all, so a scan that produces only port numbers has not yet produced anything actionable. ATT&CK describes the acquisition step as port, vulnerability and wordlist scans, and the vendors listed show both halves in practice (host scanners, and malware that scans to enumerate active services). The operational discipline: record the banner, not just the open port, because the technique that applies is a property of the service implementation and version. Also correlate with the assigned function of the host — an unexpected high-value service on a host whose role does not need it is the finding, not the scan itself. IANA service names are the reference for what a port is supposed to be, which makes an unexpected name a concrete observation rather than a judgement call.

*Disproof:* If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.

**Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.**

In practice on HTB this shows up as: ------
There are cases in which administrators block specific subnets from different regions in principle. This prevents any access to the target network. Another example is when IPS should block us. For this reason, the Decoy scanning method (`-D`) is the right choice. With this method, Nmap generates various random IP addresses inserted into the IP header to disguise the origin of the packet sent. With this method, we can generate random (`RND`) a specific number (for example: `5`) of IP addresses separated by a colon (`:`). Our real IP address is then randomly placed between the generated IP addresses. In the next example, our real IP address is therefore placed in the second position. Another critical point is that the decoys must be alive. Otherwise, the service on the target may be unreachable due to SYN-flooding security mechanisms.
#### Scan by Using Decoys

Write-up provenance: Esther7171/HackTheBox-Writeups-Walkthroughs :: Write-ups/Academy/02. Information Gathering/10. Network Enumeration with Nmap/Network Enumeration with Nmap.md (12220 words, classified network).

*Disproof:* Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.

**A service enumeration sweep verifies masscan-style discovery by comparing the open service listing against a baseline sweep where no ports respond.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the sweep range and compare the open service listing against a no-response baseline; verify only when services are listed and a replay confirms the same listing.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a network sweep from an actual service listing.

**A service enumeration technique verifies service discovery by comparing port scan banner responses against a closed-port baseline.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the port scan range and compare banner responses against a closed-port baseline; verify only when the banner identifies the service. Replay the scan and compare the baseline response.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a port scan from actual service enumeration with fingerprinting.

**Nmap service version detection with -sV probes open ports to identify the running service and its version.**

Running nmap -sV against a target sends service-specific probes to open ports and matches responses against a signature database. Increasing --version-intensity to 9 sends more probes, identifying services that disguise themselves or run on non-standard ports. Version data feeds vulnerability research and patch-level assessment.

*Disproof:* Ports are filtered or closed, or version detection returns no match for any service.

**Third-party SMB servers may disable or not support SMB signing, so enumerating signing support across hosts identifies the unsigned population where session tampering is feasible.**

Signing enumeration is the mechanism, because support varies by implementation and must be mapped host by host. Test procedure: record the signing status of a known signed Windows host as the baseline, then query the signing requirement of each host in the set and compare the unsigned host list against the baseline and against a host that does not speak SMB as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when all hosts in the set report signing required and the unsigned host list matches the non-SMB control, so no unsigned SMB population was identified The distinguishing check is the unsigned host list from the signing queries versus the host list from the non-SMB control probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Common methods to acquire a listing of services include port, vulnerability, and wordlist scans, so a wordlist scan is a legitimate service discovery step before any exploit attempt.**

Wordlist discovery is the mechanism, because the probe strings elicit service-specific responses that enumerate what is listening. Test procedure: record the banner responses of the open services as the baseline, then run a wordlist probe against the same ports and compare the service identifications against the baseline and against a scan with random non-dictionary probes as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the wordlist probes return no service identifications beyond the baseline banners and match the random-probe control, so the wordlist does not discover services The distinguishing check is the service identifications from the wordlist probes versus the identifications from the random non-dictionary probes If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Variations

**A service enumeration variant lists services running on remote hosts through port and vulnerability scans, so a scan reveals which services are running and which may be vulnerable to remote exploitation.**

The sub-form is network service discovery: adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those vulnerable to remote software exploitation, commonly through port, vulnerability and wordlist scans. The probe scans a host and compares the services listed with a baseline host known to run no services, verifying the variant when the scan accurately lists the running services. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the scan lists no services on the target and matches the empty baseline, showing service enumeration does not reveal the services.

**Service banner enumeration is a variant where connecting to each open port and reading its banner enumerates the service and version on that port.**

Mechanism: banner enumeration connects to open ports and reads the service banner, enumerating the service version on each port. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when open ports return no banner and the service on each port cannot be identified from the response.

**A service enumeration variant discovers services through multicast DNS, so a Bonjour mDNSResponder daemon that advertises a host's registered services lets an attacker enumerate them without scanning ports.**

The sub-form is mDNS service discovery: within macOS environments, adversaries may use the native Bonjour application to discover services running on other macOS hosts, and the Bonjour mDNSResponder daemon registers and advertises a host's services. The probe queries for advertised services and compares the list with a port-scan baseline, verifying the variant when mDNS reveals services the scan also finds. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mDNS query returns no services and matches the empty baseline, showing no services are advertised.

**UDP service enumeration is a variant where UDP port scanning probes UDP services that do not respond to TCP scans.**

Mechanism: UDP service enumeration sends UDP probes to ports, and a response or ICMP unreachable enumerates UDP services that TCP scans miss. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when UDP probes to all ports return ICMP port unreachable and no UDP service responds.

**The Bonjour mDNSResponder daemon advertises a host registered services on the network, so an mDNS query is a passive service discovery that needs no port scan at all.**

Passive advertisement is a distinct sub-form because the services announce themselves without being probed. Test procedure: record the services visible from a direct port scan as the baseline, then query mDNS for service announcements and compare the advertised service list against the baseline and against the port scan list as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the mDNS query returns no service announcements and the list matches an empty baseline, so no services were advertised on the network The distinguishing check is the advertised service list from the mDNS query versus the service list from the direct port scan baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Within cloud environments adversaries attempt to discover services running on other cloud hosts, so service enumeration inside a cloud network must sweep peer hosts rather than only the local machine.**

Cross-host discovery is a distinct sub-form because the interesting services run on other hosts, not on the foothold. Test procedure: record the services listening on the local cloud host as the baseline, then probe the same service ports on peer hosts in the same network and compare the peer service listing against the baseline and against a scan of isolated hosts as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when peer hosts return no additional services beyond the local listing and match the isolated-host scan control, so no services were discovered on other cloud hosts The distinguishing check is the peer host service listing versus the isolated host service listing for the same probe set If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.service_enumeration.auto.01` — service_enumeration: observe, exercise, confirm (goal: `Establish, exercise and confirm a service_enumeration condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.**

The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability. Every service that accepts network connections must have a port open for it to function at all, so the port's existence carries no information about a weakness - it is a restatement of the fact that the service is running. What makes an exposure a finding is a specific weakness reachable through that port: an unauthenticated service, a default or well-known credential, or a build with a known exploitable CVE. This rule therefore filters the open-port observation itself and holds the report to naming the reachable weakness, which is what separates reconnaissance output from a vulnerability report.

*Disproof:* The service listening on the port accepts unauthenticated requests, ships a default or well-known credential, or runs a version with a known exploitable CVE - in which case the open port is the delivery path for a real, demonstrable weakness and belongs in the report as such.

**RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.**

The lookalike is a well-known host sitting inside an otherwise clean estate: a bastion, a vendor jump host, or a lab range whose whole purpose is RDP. Every service-enumeration finding for RDP originating from these sources should be resolved against the sanctioned-endpoint list and closed, because reachability from an approved operator path is the design, not the defect. The residual check worth keeping is directional: sessions from an approved source to a destination outside the estate's service inventory are not covered by this exemption and remain reportable.

*Disproof:* Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
**Hypothesis:** NetBIOS null-session listing of shares proves SMB share enumeration
- Invalidated by: the anonymous open was denied and only the authenticated open succeeded, so enumeration listed but did not expose the share
- **Rejection rule:** a share list is not share access; require anonymous access to actually open the share content before reporting enumeration

**Hypothesis:** RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.
- Invalidated by: Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
- **Rejection rule:** RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.

**Hypothesis:** A banner that names a service proves the service is vulnerable
- Invalidated by: the banner version was not listed in the advisory and no affected behaviour was observed, so the banner alone proved no vulnerability
- **Rejection rule:** a service banner is not a vulnerability; require the named version to match an advisory and the affected behaviour to be observed

**Hypothesis:** An open port proves the service behind it is exploitable
- Invalidated by: the service responded normally to the benign request and showed no anomalous behaviour, so the open port alone proved no exploitability
- **Rejection rule:** an open port is not exploitability; require anomalous behaviour or a matched advisory before reporting an exploitable service

## Validation

**An RDP session is confirmed malicious only when the account's enumeration-derived RDP access rights and the origin of its credential both support the session; rights alone or a successful session alone are insufficient.**

Enumerate who actually has RDP access to which hosts before judging any session -- in a typical domain a large share of users can RDP to a common file or build host, and that shared access is what makes credential spraying productive, because one sprayed password unlocks one session on a host many accounts can reach. The confirming test then has two halves: the session's account appears in the enumerated RDP-access set for that destination, and the credential it used was obtained by a spray, a roast or a hash replay rather than issued to the operator. Both halves present means reportable; either alone means the session is expected behaviour that happens to look like an intrusion.

*Disproof:* Proof the claim wrong would be a session where the account holds no enumerated RDP right to the destination yet the session succeeded, or one where the credential was legitimately issued to the operator but the session still carried a non-standard channel and created a forward -- in either case rights and credential origin would not have discriminated the finding, and channel plus process evidence would have to be the deciding signal.

**Where policy requires both outbound and inbound signing, a host that accepts unsigned sessions fails validation, so each host must be checked against the required direction combination.**

Direction-specific validation is the point, because a host can enforce one direction and accept the other. Test procedure: record the session result for a fully signed host as the baseline, then attempt unsigned outbound and unsigned inbound sessions separately against each host and compare the results against the baseline and against a host with signing disabled as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when unsigned sessions are rejected in both directions on every host and match the fully signed baseline, so no host accepts unsigned traffic The distinguishing check is the session result for unsigned outbound and unsigned inbound probes versus the fully signed baseline session result If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A service enumeration test is proven when scanning identifies open ports on the victim, because each open port response proves a listening service.**

Test procedure: record the port response for a known open port as the baseline, then scan the target host and compare the identified open ports against the baseline and against a closed host as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Open ports identified on the target that match the baseline open port prove enumeration identified them.

*Disproof:* Refuted when the scan identifies no open ports and matches the closed-host control, so enumeration did not identify ports. The distinguishing check is the identified ports versus the baseline.

**Service enumeration via port scan is proved by scanning ports and receiving open ports with service names in the scan output.**

Mechanism: service enumeration scans ports and identifies the service on each open port, so a port scan output listing open ports and services proves enumeration. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the port scan shows all ports closed or filtered and no service names are returned.

**Service version detection is proved by a version scan that returns the product and version for each open service port.**

Mechanism: version detection interrogates each open service port and returns the product and version, enumerating the service versions. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the version scan returns only the port number with no product or version for any service.

**SMB signing verifies data integrity of the session, so a test that modifies a message in transit and observes whether the session rejects it proves whether signing operates.**

Tamper rejection is the falsifiable observable, because signing exists precisely to detect modified messages. Test procedure: record the response for an unmodified SMB session as the baseline, then replay a session with a tampered message body and compare the session rejection response against the baseline and against an unsigned session as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the tampered message is accepted and the session completes identically to the baseline, so signing did not detect the modification The distinguishing check is the session rejection response for the tampered message versus the session completion response for the unmodified baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1046/>
- **capec.mitre.org** (standard)
  - <https://capec.mitre.org/data/definitions/300.html>
- **charlesreid1.com** (practitioner)
  - <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
- **claroty.com** (writeup)
  - <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/200.html>
- **dev.to** (practitioner)
  - <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p>
- **github.com** (practitioner)
  - <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
  - <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **nmap.org** (docs)
  - <https://nmap.org/book/man-briefoptions.html>
  - <https://nmap.org/docs.html>
- **raw.githubusercontent.com** (writeup)
  - <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc6335.html>
  - <https://www.rfc-editor.org/rfc/rfc6763.html>
- **sammyha.github.io** (practitioner)
  - <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
  - <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
