<!-- GENERATED from db/wks.db — do not edit -->
# Exposed Remote Services

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 144 items, 46 supported, 8 FP rules, 1 chains

An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.

**Aliases:** exposed service, exposed services, remote services, internet facing service, management interface exposure

## Prerequisite

- **No exposed service claim is valid until external reachability is proven from outside the perimeter, because an internal-only listener is not exposed regardless of its configuration.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the external probe is refused or times out while the internal probe succeeds; then the service is internal and the exposure claim must be withdrawn.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
- **Internet-facing building management and CPS devices commonly ship with unmanaged third-party remote access tooling and open network ports, which is the precondition that turns an exposed-services finding into a lateral-movement entry point.**  
  `high_confidence` · score 0.844 · disproved by: An inventory showing these CPS environments with no third-party remote access agents and no non-essential open ports would refute the claim for that estate.
  sources: <https://labs.watchtowr.com/here-we-go-again-citrix-netscaler-dtls-preauth-memory-overflow-cve-2026-88772/> · <https://www.claroty.com/blog/claroty-team82-state-of-cps-security-2025-report-building-management-system-exposures>

## Signal

- **Connection volume to an external remote service from many distinct addresses is the signal of exposure being probed, because legitimate users connect from a narrow address set.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every connection originates from documented user or partner address ranges; then the volume is legitimate use, not probing.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **Continued operator access carried over a legitimate service with no new listening port open is an early observable for tunnelling that no new-port rule will ever fire on.**  
  `high_confidence` · score 0.844 · disproved by: If the remote-access exposure is attributable to an approved corporate tunnel service whose domain is on the sanctioned allowlist and whose client was deployed by the platform team, then the session is sanctioned remote access and the tunnelling hypothesis is invalidated.
  sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/>
- **Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.**  
  `high_confidence` · score 0.8355 · disproved by: If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
  sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>

## Technique

- **Adversaries leverage external-facing remote services for initial access, because an internet-reachable service accepts connections from anyone who can reach it.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the service is not externally reachable or refuses unauthenticated connections; then it is not an external initial access path.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
- **Debug Endpoints Active on Production Server: Unprotected debug/vendor endpoints expose server configuration and internal APIs**  
  `high_confidence` · score 0.8465 · disproved by: Debug endpoints are removed in production, or access is restricted by IP/authentication
  sources: <https://owasp.org/www-community/attacks/Debug_Endpoints> · <https://www.cisa.gov/known-exploited-vulnerabilities>
- **WebDAV Enabled on Server: Misconfigured WebDAV allows unauthorized file read/write on web server**  
  `high_confidence` · score 0.838 · disproved by: WebDAV is disabled, restricted to internal networks, or WAF blocks WebDAV methods
  sources: <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/> · <https://owasp.org/www-community/attacks/Web_DAV>
- **CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.**  
  `high_confidence` · score 0.8295 · disproved by: The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
  sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
- **CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.**  
  `high_confidence` · score 0.8295 · disproved by: The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
  sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384>
- **Default Credentials on Exposed Services: Well-known default credentials (admin/admin, root/root) allow unauthorized access**  
  `high_confidence` · score 0.819 · disproved by: Default credentials changed on first deployment, or credential management in place
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=default+credential>
- **MongoDB Exposed on Internet: Unauthenticated MongoDB instances accessible without authentication**  
  `high_confidence` · score 0.819 · disproved by: MongoDB authentication enabled, bound to localhost, firewall restricts 27017
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=mongodb+27017>
- **RDP Open on Internet: Remote Desktop Protocol accessible without VPN or bastion host**  
  `high_confidence` · score 0.819 · disproved by: RDP behind VPN/bastion, NLA enforced, 3389 firewalled, MFA required
  sources: <https://learn.microsoft.com/en-us/remote/desktop-security/> · <https://www.cisa.gov/known-exploited-vulnerabilities>
- **S3 Bucket Open/Unrestricted Access: Misconfigured AWS S3 bucket allows public read/write of sensitive data**  
  `high_confidence` · score 0.819 · disproved by: S3 bucket private access only, block public access settings enabled, bucket policies deny public access
  sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html> · <https://www.cisa.gov/known-exploited-vulnerabilities>
- **VNC Server Exposed on Internet: Unauthorized VNC access allows graphical system control**  
  `high_confidence` · score 0.819 · disproved by: VNC behind VPN, strong auth enabled, disabled on public interfaces, firewall 5900+
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/vnc-security>
- **A service exposed on an unexpected port is identified by matching its banner and behaviour to a known product, which is what makes the correct next step discoverable.**  
  `high_confidence` · score 0.818 · disproved by: Refuted when the service returns no banner and no identifiable protocol behaviour, leaving nothing to match against a known product.
  sources: <https://attack.mitre.org/tactics/TA0001/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md>
- **DNS Zone Transfer: Misconfigured DNS allows full zone transfer revealing all internal hostnames and records**  
  `high_confidence` · score 0.8105 · disproved by: AXFR restricted to secondary servers only, or TSIG authentication required
  sources: <https://datatracker.ietf.org/doc/html/rfc5936> · <https://www.sans.org/top25-dangerous-computer-flaws/>
- **Treat unexpected HA failovers or appliance restarts on internet-facing Gateways within the same time window as supporting evidence of potential exploitation.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when an unexpected HA failover or appliance restart occurs in the same window with no exploitation indicators such as NSPPE crash, pitboss failure, or new .sig files. Settle it by correlating the failover timestamps with those signals; if the failover is isolated and none of the exploitation markers appear, it is not supporting evidence of exploitation.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
- **CVE-2019-11043 is an out-of-bounds write in PHP-FPM's FastCGI path handling: NVD records that in PHP 7.1.x before 7.1.33, 7.2.x before 7.2.24, and 7.3.x before 7.3.11, certain FPM configurations allow a write past allocated buffers into FCGI protocol data, opening remote code execution.**  
  `high_confidence` · score 0.802 · disproved by: The finding fails when the target runs a fixed PHP release, uses a non-FPM SAPI, or its FPM configuration does not expose the FCGI path described by the CVE; a banner match without the vulnerable path is only a version observation.
  sources: <https://cwe.mitre.org/data/definitions/787.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11043>
- **HTTP/HTTPS Service Enumeration and Technology Detection: Identifying web servers, frameworks, CMS, and applications running on HTTP ports.**  
  `high_confidence` · score 0.79
  sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://tool_output>
- **SSH Brute-Force on Exposed Service: Port 22 accessible, weak passwords allow account compromise**  
  `high_confidence` · score 0.783 · disproved by: Key-based auth only, fail2ban active, password auth disabled, MFA for SSH
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/ssh-configuration-best-practice>
- **SNMP Service Enumeration and Information Disclosure: Extracting system information via SNMP community strings (public/private) and MIB walking.**  
  `high_confidence` · score 0.73
  sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://tool_output>
- **Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis): Detecting database versions, default credentials, authentication bypasses, and data exposure.**  
  `supported` · score 0.7075
  sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://tool_output>
- **Docker/Kubernetes Exposed API Enumeration: Detecting exposed Docker daemon (2375/2376), Kubernetes API (6443/8443), Kubelet (10250), and etcd (2379).**  
  `supported` · score 0.7075
  sources: <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/aquasecurity/kube-hunter> · <local://tool_output>
- **RDP Service Enumeration and BlueKeep/DejaBlue Detection: Detecting RDP exposure, version, encryption level, and critical vulnerabilities (BlueKeep CVE-2019-0708).**  
  `supported` · score 0.7075
  sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://tool_output>
- **Comprehensive Service Enumeration with Nmap: Full port scanning, service version detection, and script-based enumeration for attack surface mapping.**  
  `supported` · score 0.7075
  sources: <https://github.com/RustScan/RustScan> · <https://nmap.org/book/man.html> · <local://tool_output>
- **SMB Service Enumeration and Share/Session/Null Session Analysis: Enumerating SMB shares, sessions, users, groups, and null session capabilities for lateral movement prep.**  
  `supported` · score 0.7075
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/cddmp/enum4linux-ng> · <local://tool_output>
- **SSH Service Enumeration and Weak Configuration Detection: Detecting SSH versions, supported algorithms, authentication methods, and misconfigurations.**  
  `supported` · score 0.7075
  sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://tool_output>
- **: **  
  `supported` · score 0.6005
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=elasticsearch>

## Test

- **An exposed service test compares an unauthenticated probe against an authenticated request, because identical rejection proves authentication is enforced.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the unauthenticated request is rejected while the authenticated request succeeds; then authentication is enforced and no exposure is proven.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
- **An exposed service test verifies exposure by comparing an external probe response and service banner against an internal-only baseline where the port is closed.**  
  `high_confidence` · score 0.948 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a service that is merely installed from one that is publicly exposed.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/>
- **An Internet-facing host that can be exploited for initial access proves an exposed service when the public-facing application is reachable and exploitable from outside.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the public-facing host is unreachable or not exploitable and the result matches the internal baseline, so no exposure was proven. The distinguishing check is the public host exploit result versus the baseline.
  sources: <https://attack.mitre.org/tactics/TA0001/> · <https://nmap.org/docs.html>
- **Service banner disclosure is proved by connecting to an exposed port and receiving a banner that names the service and version.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the connection returns no banner or only a generic greeting with no service or version information.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://nmap.org/docs.html>
- **Exposed service is proved by a port scan that shows a listening port open on an internet-facing host that should not be exposed.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the port scan shows the port closed or filtered and a follow-up connection attempt fails, so no exposed service is listening.
  sources: <https://attack.mitre.org/tactics/TA0001/> · <https://nmap.org/docs.html>

## Validation

- **An admin panel exposure validation requests the panel without credentials and compares it against an authenticated request, because only unauthenticated reach proves administrative exposure.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the unauthenticated request is rejected and only the authenticated request reaches the panel; then administrative access is not exposed.
  sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
- **Nmap as a network scanning tool that connects using OpenSSL and RPC bruteforcing proves exposed service discovery when it enumerates listeners through encryption-tolerant probes.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when an Nmap scan discovers no listeners beyond the baseline with no scan, so no exposure was discovered. The distinguishing check is the scanned ports versus the baseline.
  sources: <https://attack.mitre.org/tactics/TA0001/> · <https://nmap.org/docs.html>

## Fp Rule

- **A service on a public port does not prove the service is exposed to attack, because exposure requires anomalous behaviour or a matched advisory beyond the public port.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the public service shows attack exposure.
  sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
- **Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.909 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "They should be seen as general hunting guidance until more is known ab" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.cyber.gc.ca/en/guidance/security-considerations-edge-devices-itsm80101> · <https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices> · <https://www.cisa.gov/news-events/news/cisa-orders-federal-agencies-strengthen-edge-device-security-amid-rising-cyber-threats>
- **An SSH service answering on an unusual high TCP port on a consumer or edge device is a vendor port-forward feature, not attacker persistence; the discriminator is whether the port serves the vendor's own management tunnel rather than a general-purpose login.**  
  `high_confidence` · score 0.8255 · disproved by: The high-port SSH service hands an interactive shell to an unexpected source, or its host key rotates across scans without a firmware change, showing the daemon is being used as an operator foothold rather than as a vendor management tunnel.
  sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2291> · <https://www.helpnetsecurity.com/2026/03/24/detectify-ip-range-scanning/>

## Variant

- **The persistence anchor variant keeps an external remote service as a foothold, because the same external-facing service that grants initial access also maintains it.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every session through the service belongs to a documented user with a normal pattern; then no persistence anchor is present.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
- **An exposed Docker API variant of exposed services lets an external caller reach the container API, because the API port is internet-facing and accepts unauthenticated container requests.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the exposed port returns no API response and matches the baseline closed-port result, so the Docker API was not externally reachable. The distinguishing check is the exposed-port response versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
- **An internet-facing remote service variant is leveraged to compromise and retain access, because the exposed service accepts external connections that persist after initial compromise.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when external login fails and matches the firewalled control while the baseline succeeds, so the service was not leveraged. The distinguishing check is the external login result versus the firewalled control.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
- **Exposed admin service is a variant where an administrative interface is listening on an exposed port reachable without authentication.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the admin interface returns 401 for unauthenticated requests and is not reachable from an untrusted network.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://nmap.org/docs.html>
- **Unnecessary exposed service is a variant where a service that is not required for the host function is listening on an exposed port.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the service is not listening on any exposed port and the host function works without it.
  sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://nmap.org/docs.html>

## Chain Link

- **Compromise of an internet-facing web application hands the next link whatever cloud scope that application's own identity carries, because application-held credentials and workload identity tokens are authorized independently of the user who reached the application.**  
  `high_confidence` · score 0.9175 · disproved by: If the application's identity is scoped to nothing outside its own resource, or the identity endpoint is unreachable from the compromised context, or the token is rejected for the target resource, then authentication alone did not grant broader authorization and the chain stops inside the application.
  sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://learn.microsoft.com/en-us/aspnet/core/security/authorization> · <https://www.microsoft.com/en-us/security/blog/2026/09/09/threat-matrix-mapping-threats-across-cloud-web-applications/>
- **An administrative or remote service reachable from where policy forbids it is initial access rather than a standalone exposure, because the reachable authentication surface is what a relay primitive later supplies with credentials it could not otherwise obtain.**  
  `high_confidence` · score 0.9175 · disproved by: Refuted if the administrative service is not reachable from the untrusted segment, or if the service enforces message signing or channel binding on every inbound authentication such that a relayed response is rejected; with either condition the exposure yields no credential and the chain stops at reconnaissance.
  sources: <https://attack.mitre.org/techniques/T1133/> · <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## False-positive rules

- **Hypothesis:** An SSH service listening on an unusual high TCP port is an exposed remote service finding.
  - **Invalidated by:** The listener is a vendor port forward terminating on a managed relay that accepts connections only from the vendor's own management subnet, and no account authenticated from the scanning source; the non-standard port is the vendor's published configuration, not an additional exposure.
  - **Rule:** A non-standard port is not a finding by itself. Establish what the listener terminates on, whether logins are restricted to a vendor relay, and whether authentication succeeded from an untrusted source; only the last of those is an exposed remote service.

- **Hypothesis:** A service on a public port proves the service is exposed to attack
  - **Invalidated by:** the service responded normally and showed no anomalous behaviour, so the public port alone proved no attack surface beyond the service itself
  - **Rule:** a public port is not attack exposure by itself; require anomalous behaviour or a matched advisory before reporting an exposed service risk

- **Hypothesis:** An admin panel on a public port proves administrative access is exposed
  - **Invalidated by:** the unauthenticated request was rejected and only the authenticated request reached the panel, so administrative access was not exposed
  - **Rule:** a public admin panel URL is not exposed access; require an unauthenticated request to actually reach administrative functionality

- **Hypothesis:** An SSH service answering on an unusual high TCP port on a consumer or edge device is a vendor port-forward feature, not attacker persistence; the discriminator is whether the port serves the vendor's own management tunnel rather than a general-purpose login.
  - **Invalidated by:** The high-port SSH service hands an interactive shell to an unexpected source, or its host key rotates across scans without a firmware change, showing the daemon is being used as an operator foothold rather than as a vendor management tunnel.
  - **Rule:** An SSH service answering on an unusual high TCP port on a consumer or edge device is a vendor port-forward feature, not attacker persistence; the discriminator is whether the port serves the vendor's own management tunnel rather than a general-purpose login.

- **Hypothesis:** A service on a public port does not prove the service is exposed to attack, because exposure requires anomalous behaviour or a matched advisory beyond the public port.
  - **Invalidated by:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the public service shows attack exposure.
  - **Rule:** A service on a public port does not prove the service is exposed to attack, because exposure requires anomalous behaviour or a matched advisory beyond the public port.

## Related classes (via chains)

- `smb` SMB/CIFS Abuse (2 chains)
- `lateral_movement` Lateral Movement (2 chains)
