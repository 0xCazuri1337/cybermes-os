# Methodology — Exposed Remote Services

> Derived from 28 verified items. Regenerate with `python -m wks.methodgen --class exposed_services --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.

**References.** CWE-200

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**No exposed service claim is valid until external reachability is proven from outside the perimeter, because an internal-only listener is not exposed regardless of its configuration.**

Mechanism: the prerequisite probes the service from an external vantage point and records whether the connection succeeds. Only a successful external connection makes the service's configuration relevant to exposure. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the external probe is refused or times out while the internal probe succeeds; then the service is internal and the exposure claim must be withdrawn.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1133/); [nmap.org](https://nmap.org/docs.html)

**Internet-facing building management and CPS devices commonly ship with unmanaged third-party remote access tooling and open network ports, which is the precondition that turns an exposed-services finding into a lateral-movement entry point.**

A hunter should inventory remote-access agents and open ports on non-IT-exposed building systems before anything else, because these are the pivot points into an otherwise segmented network, and should rank an open port as an attack path rather than as a hygiene finding. The precondition framing matters: the exposure itself is ordinary, and the severity comes from what the reachable device trusts once it is spoken to. The claim is falsified by an estate inventory showing no third-party remote access agents and no non-essential open ports on these systems.

- *Disproof:* An inventory showing these CPS environments with no third-party remote access agents and no non-essential open ports would refute the claim for that estate.
- *Evidence:* high_confidence — [claroty.com](https://www.claroty.com/blog/claroty-team82-state-of-cps-security-2025-report-building-management-system-exposures); [labs.watchtowr.com](https://labs.watchtowr.com/here-we-go-again-citrix-netscaler-dtls-preauth-memory-overflow-cve-2026-88772/)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Connection volume to an external remote service from many distinct addresses is the signal of exposure being probed, because legitimate users connect from a narrow address set.**

Mechanism: exposure invites scanning and credential attacks, which produce many distinct source addresses attempting authentication. The signal compares source-address diversity against a baseline of legitimate user addresses. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every connection originates from documented user or partner address ranges; then the volume is legitimate use, not probing.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1133/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**Continued operator access carried over a legitimate service with no new listening port open is an early observable for tunnelling that no new-port rule will ever fire on.**

A tunnelling operator who wants to stay invisible does not open a port: they encapsulate traffic inside something already allowed so it looks like a benign stream. Observed shapes include Microsoft dev tunnels publishing a local service to a *.devtunnels.ms name, TCP-over-RDP tunnels riding an existing RDP session, and netsh portproxy redirecting a web port to an SMB port. The early observable is therefore behavioural, not port-based: a host maintaining an outbound session to a tunnelling service provider domain, or an inbound web port whose destination is a protocol that does not belong on that port. Port-diff alerting is structurally blind to this because no new port is ever opened.

- *Disproof:* If the remote-access exposure is attributable to an approved corporate tunnel service whose domain is on the sanctioned allowlist and whose client was deployed by the platform team, then the session is sanctioned remote access and the tunnelling hypothesis is invalidated.
- *Evidence:* high_confidence — [nccgroup.com](https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/); [securelist.com](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)

**Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.**

Where appliances sit on the public edge, patch state is the first question to answer because the same products appear repeatedly in exploited-in-the-wild advisories. For a hunter this makes fingerprinting versions and patch state a primary signal: it identifies reachable weakness before any payload is attempted, and it lets a mundane patch-gap outrank a novel finding on the same asset when remediation is the goal. Published exploitation references also confirm the attack surface is real, which raises confidence that a similar exposure on a sibling asset is worth reporting.

- *Disproof:* If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
- *Evidence:* high_confidence — [blog.trailofbits.com](https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Adversaries leverage external-facing remote services for initial access, because an internet-reachable service accepts connections from anyone who can reach it.**

Mechanism: an external remote service listens beyond the perimeter and authenticates whoever connects. The hunter records the service, its authentication requirements, and the response to an unauthenticated probe compared against an authenticated baseline. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the service is not externally reachable or refuses unauthenticated connections; then it is not an external initial access path.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1133/); [nmap.org](https://nmap.org/docs.html)

**CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.**

Tomcat's PersistenceManager can persist sessions to a FileStore; if the attacker can write a file and knows its path, a request that selects that session causes the server to deserialize the file's contents. NVD lists the affected Tomcat branches and the FileStore/filter conditions. CWE-502 describes the underlying primitive: deserializing untrusted data without ensuring the result is valid. The test should confirm the Tomcat version, the PersistenceManager/FileStore configuration, and an attacker-writable session file; the presence of Tomcat or a session cookie alone is not enough.

- *Disproof:* The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/502.html); [services.nvd.nist.gov](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484)

**CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.**

Jackson's polymorphic deserialization can instantiate classes named in attacker-controlled data. NVD records that versions before 2.9.9.1 fail to block logback-core and that remote code execution may be possible depending on the classpath. CWE-502 describes the primitive: untrusted data is deserialized without ensuring the result is valid. The test should confirm the jackson-databind version, the presence of logback-core, and a request path that reaches an untyped deserialization sink; a library version alone is a lead.

- *Disproof:* The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/502.html); [services.nvd.nist.gov](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384)

**A service exposed on an unexpected port is identified by matching its banner and behaviour to a known product, which is what makes the correct next step discoverable.**

In practice on HTB this shows up as: | **Command** | **Description** |
| ---- | ---- |
| `sudo nmap --script ms-sql-info,ms-sql-empty-password,ms-sql-xp-cmdshell,ms-sql-config,ms-sql-ntlm-info,ms-sql-tables,ms-sql-hasdbaccess,ms-sql-dac,ms-sql-dump-hashes --script-args mssql.instance-port=1433,mssql.username=sa,mssql.password=,mssql.instance-name=MSSQLSERVER -sV -p 1433 <IP>` | Nmap port scan |
| `mssqlclient.py <user>@<FQDN/IP> -windows-auth` | Log in to the MSSQL server using Windows authentication. |
| `SQL> select name from sys.databases` | Select databases in mssqlclient |

Write-up provenance: ajcriado/htb-writeups :: Academy/CPTS/Content Summary/04. Footprinting.md (1810 words, classified network).

- *Disproof:* Refuted when the service returns no banner and no identifiable protocol behaviour, leaving nothing to match against a known product.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/tactics/TA0001/); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/200.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md)

**Treat unexpected HA failovers or appliance restarts on internet-facing Gateways within the same time window as supporting evidence of potential exploitation.**

exited or was terminated by a signal. Also monitor for the creation of new NSPPE core files under /var/core/. 
 
 
 Alert when pitboss does not restart NSPPE. Monitor for pitboss messages containing pitboss NOT restarting NSPPE. Alert on these messages and NSPPE kernel termination/crash events independently rather than requiring both conditions to occur. 
 
 
 Correlate with availability events. Treat unexpected HA failovers or appliance restarts on internet-facing Gateways within the same time window as supporting evidence of potential exploitation. 
 
 
 File System and Configuration Integrity 
 
 
 Monitor critical VPN script paths. Detect the creation, modification, or staging of .sig files, including files such as nsgclient.sig, within VPN-related directories such as: 
 
 
 
 /var/netscaler/gui/vpn/scripts/linux/ 
 
 
 /netscaler/ns_gui/vpn/scripts/linux/ 
 
 
 /var/netscaler/gui/vpns/scripts/vista/ 
 
 
 /var/netscaler/gui/vpns/scripts/

- *Disproof:* Refuted when an unexpected HA failover or appliance restart occurs in the same window with no exploitation indicators such as NSPPE crash, pitboss failure, or new .sig files. Settle it by correlating the failover timestamps with those signals; if the failover is isolated and none of the exploitation markers appear, it is not supporting evidence of exploitation.
- *Evidence:* high_confidence — [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances); [trustedsec.com](https://trustedsec.com/blog/most-reported-web-findings-of-2023)

**CVE-2019-11043 is an out-of-bounds write in PHP-FPM's FastCGI path handling: NVD records that in PHP 7.1.x before 7.1.33, 7.2.x before 7.2.24, and 7.3.x before 7.3.11, certain FPM configurations allow a write past allocated buffers into FCGI protocol data, opening remote code execution.**

The vulnerable surface is an exposed PHP-FPM listener, not the PHP application alone. NVD identifies the affected PHP branches and the FPM setup condition; the write crosses the buffer reserved for FCGI protocol data, which is why the bug can become remote code execution rather than a crash. The CWE-787 definition describes the same primitive: writing past the end or before the beginning of the intended buffer. A test should confirm the exact PHP/FPM version, the reachable FastCGI path, and whether the FPM configuration matches the published condition. A version banner or PHP presence alone is not proof.

- *Disproof:* The finding fails when the target runs a fixed PHP release, uses a non-FPM SAPI, or its FPM configuration does not expose the FCGI path described by the CVE; a banner match without the vulnerable path is only a version observation.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/787.html); [services.nvd.nist.gov](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11043)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**An admin panel exposure validation requests the panel without credentials and compares it against an authenticated request, because only unauthenticated reach proves administrative exposure.**

Mechanism: the validator requests the administrative interface with no credentials, records the response status and any functionality reached, then repeats with credentials as control. Unauthenticated reach to administrative functionality validates exposure. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the unauthenticated request is rejected and only the authenticated request reaches the panel; then administrative access is not exposed.
- *Evidence:* high_confidence — [nmap.org](https://nmap.org/docs.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**Nmap as a network scanning tool that connects using OpenSSL and RPC bruteforcing proves exposed service discovery when it enumerates listeners through encryption-tolerant probes.**

Test procedure: record the listeners with no scan as the baseline, then run an Nmap scan and compare the discovered ports against the baseline and against a closed filtered range as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Listeners that appear only after the scan show Nmap discovery.

- *Disproof:* Refuted when an Nmap scan discovers no listeners beyond the baseline with no scan, so no exposure was discovered. The distinguishing check is the scanned ports versus the baseline.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/tactics/TA0001/); [nmap.org](https://nmap.org/docs.html)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A service on a public port does not prove the service is exposed to attack, because exposure requires anomalous behaviour or a matched advisory beyond the public port.**

Mechanism: the rejection rule sends a benign request and compares the response against the documented normal response. A normal response confirms the rule; anomalous behaviour defeats it. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the public service shows attack exposure.
- *Evidence:* high_confidence — [nmap.org](https://nmap.org/docs.html); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6335.html)

**Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.

Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "They should be seen as general hunting guidance until more is known ab" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances); [www.cisa.gov](https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices); [www.cyber.gc.ca](https://www.cyber.gc.ca/en/guidance/security-considerations-edge-devices-itsm80101)

**An SSH service answering on an unusual high TCP port on a consumer or edge device is a vendor port-forward feature, not attacker persistence; the discriminator is whether the port serves the vendor's own management tunnel rather than a general-purpose login.**

The observation that produces this false positive is port 22 absent and SSH present on, for example, TCP 20001, which reads as an operator having moved the shell off the default port to evade detection. Measured across real internet-wide data, SSH appeared on non-standard ports nearly as often as on port 22, so a non-standard port is a population norm rather than an anomaly. A concrete benign instance is a home router whose dropbear SSH service is present and running on port TCP 0.0.0.0:20001 and serves to only allow port forwarding to enable remote cloud connections to the device's configuration service for app-based configuration. That is a vendor cloud-management tunnel: the daemon exists to forward a vendor app session, and it is reachable from the LAN side or the vendor's path by design. The distinguishing test is not the port number but the purpose: does the SSH daemon grant a general interactive shell to an arbitrary source, or does it only relay the vendor management protocol, and is the account/key set constrained to that relay? A high port with a general shell and rotating unknown host keys is a finding; a high port wired to one vendor management endpoint is inventory.

- *Disproof:* The high-port SSH service hands an interactive shell to an unexpected source, or its host key rotates across scans without a firmware change, showing the daemon is being used as an operator foothold rather than as a vendor management tunnel.
- *Evidence:* high_confidence — [helpnetsecurity.com](https://www.helpnetsecurity.com/2026/03/24/detectify-ip-range-scanning/); [talosintelligence.com](https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2291)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 6. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Compromise of an internet-facing web application hands the next link whatever cloud scope that application's own identity carries, because application-held credentials and workload identity tokens are authorized independently of the user who reached the application.**

Previous primitive hands over: an execution or injection foothold inside the web app process. Microsoft notes that if threat actors compromise the application, they can often extract or leverage these credentials to access additional cloud resources, and separately that threat actors who gain access to a web app can leverage their access to the IMDS endpoint to get the workload identity's token. Precondition the NEXT link needs: an identity endpoint or configuration secret readable from inside the app, which is the ordinary case for managed identities and app config. Observation that proves this segment: a token or connection string is obtained from the app runtime and is then accepted against a resource the human attacker has no direct role for, proving the authorization boundary that mattered was the application's, not the user's. The handoff is a token scoped to other cloud resources, so the next link consumes it against those resources.

- *Disproof:* If the application's identity is scoped to nothing outside its own resource, or the identity endpoint is unreachable from the compromised context, or the token is rejected for the target resource, then authentication alone did not grant broader authorization and the chain stops inside the application.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/862.html); [learn.microsoft.com](https://learn.microsoft.com/en-us/aspnet/core/security/authorization); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/09/threat-matrix-mapping-threats-across-cloud-web-applications/)

**An administrative or remote service reachable from where policy forbids it is initial access rather than a standalone exposure, because the reachable authentication surface is what a relay primitive later supplies with credentials it could not otherwise obtain.**

The exposure and the relay are separate findings that must be reported as one chain or as nothing. The exposure half: an administrative or remote service reachable from a network segment where policy forbids it concedes its authentication surface to that reachability - the control that failed is segmentation, and the consequence is that every authentication mechanism the service offers is now attackable from a position it was never meant to be reached from. The relay half: once such a service answers an outbound or coerced authentication, it hands its own credentials to the party that challenged it, so the exposure converts directly into a credential for the next protocol. The two published halves make this explicit on both sides: Kerberoasting needs only that a low-privileged account and a valid ticket exist to request weakened-encryption service tickets, and it does not matter whether that account actually holds access permissions for those services; separately, forced outbound authentication to an attacker-chosen SMB host returns the server's own NTLM credentials to that host. Compose them and the boundary matters twice - first the attacker needs the service to be reachable at all, and second the relayed credential must land on a service that does not enforce signing or channel binding. Test the chain by confirming reachability from the untrusted segment and then confirming an authentication exchange that returns a credential, not by confirming the port is open.

- *Disproof:* Refuted if the administrative service is not reachable from the untrusted segment, or if the service enforces message signing or channel binding on every inbound authentication such that a relayed response is rejected; with either condition the exposure yields no credential and the chain stops at reconnaissance.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-ldap); [attack.mitre.org](https://attack.mitre.org/techniques/T1133/); [securelist.com](https://securelist.com/tr/network-anomaly-detection-in-kata/120892/)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
