# Methodology — Exposed Remote Services

> Derived from 46 verified items. Regenerate with `python -m wks.methodgen --class exposed_services --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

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

**Debug Endpoints Active on Production Server: Unprotected debug/vendor endpoints expose server configuration and internal APIs**

Debug endpoint chain: (1) Production server retains debug endpoints (/, /debug, /admin, /vendor), (2) Endpoints expose server status, configuration, environment variables, (3) Debug pages often have RCE or arbitrary file read vulnerabilities, (4) Tools: curl, browser navigation to debug paths, (5) Real-world: Exposures of /admin, /debug, /phpinfo, /manager endpoints on production clouds, (6) Prevention: Remove all debug endpoints before deployment, environment-specific configs, disable vendor debug in production.

- *Disproof:* Debug endpoints are removed in production, or access is restricted by IP/authentication
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [owasp.org](https://owasp.org/www-community/attacks/Debug_Endpoints)

**WebDAV Enabled on Server: Misconfigured WebDAV allows unauthorized file read/write on web server**

WebDAV exploitation chain: (1) WebDAV (HTTP methods: PROPFIND, MKCOL, PUT, DELETE) enabled on server, (2) Attacker sends PROPFIND request to enumerate directory structure, (3) Successful responses reveal file paths, permissions, and repository structure, (4) Attacker uses PUT to upload malicious files (webshells, PHP/RCE), (5) Tools: curl with WebDAV methods, cadaver, davtest, (6) Real-world: Default IIS/WebServer configs, forgotten WebDAV installations, (7) Prevention: Disable WebDAV methods, restrict to required origins, WAF rules blocking WebDAV methods.

- *Disproof:* WebDAV is disabled, restricted to internal networks, or WAF blocks WebDAV methods
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/); [owasp.org](https://owasp.org/www-community/attacks/Web_DAV)

**CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.**

Tomcat's PersistenceManager can persist sessions to a FileStore; if the attacker can write a file and knows its path, a request that selects that session causes the server to deserialize the file's contents. NVD lists the affected Tomcat branches and the FileStore/filter conditions. CWE-502 describes the underlying primitive: deserializing untrusted data without ensuring the result is valid. The test should confirm the Tomcat version, the PersistenceManager/FileStore configuration, and an attacker-writable session file; the presence of Tomcat or a session cookie alone is not enough.

- *Disproof:* The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/502.html); [services.nvd.nist.gov](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484)

**CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.**

Jackson's polymorphic deserialization can instantiate classes named in attacker-controlled data. NVD records that versions before 2.9.9.1 fail to block logback-core and that remote code execution may be possible depending on the classpath. CWE-502 describes the primitive: untrusted data is deserialized without ensuring the result is valid. The test should confirm the jackson-databind version, the presence of logback-core, and a request path that reaches an untyped deserialization sink; a library version alone is a lead.

- *Disproof:* The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/502.html); [services.nvd.nist.gov](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384)

**Default Credentials on Exposed Services: Well-known default credentials (admin/admin, root/root) allow unauthorized access**

Default credential chain: (1) Exposed service (router, IP camera, server) uses default credentials, (2) Attacker attempts admin/admin, root/root, printer/password, (3) Successful authentication grants full control, (4) Tools: automated default credential lists, shodan search, (5) Real-world: Billions of IoT devices with default creds observed in censuses, (6) Prevention: Change default credentials on first deployment, credential management, disable default logins.

- *Disproof:* Default credentials changed on first deployment, or credential management in place
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [shodan.io](https://www.shodan.io/search?query=default+credential)

**MongoDB Exposed on Internet: Unauthenticated MongoDB instances accessible without authentication**

MongoDB exposure chain: (1) MongoDB database bound to 0.0.0.0 or with no auth, (2) Attacker accesses via port 27017 without credentials, (3) Enumerates databases, collections, documents, downloads entire dataset, (4) Tools: mongosh, mongo-cli, automated MongoDB scanners, (5) Real-world: Hundreds of thousands of exposed MongoDB instances, ransomware campaigns, (6) Prevention: Enable authentication, bind to localhost, firewall MongoDB, use MongoDB Atlas with proper auth.

- *Disproof:* MongoDB authentication enabled, bound to localhost, firewall restricts 27017
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [shodan.io](https://www.shodan.io/search?query=mongodb+27017)

**RDP Open on Internet: Remote Desktop Protocol accessible without VPN or bastion host**

RDP exposure chain: (1) RDP (port 3389) exposed on public IP without proper gateway, (2) Attacker brute-forces credentials or uses zero-click RDP exploits, (3) Successful login grants full system access, (4) Tools: rdp-client, xfreerdp, brute-force scripts, (5) Real-world: RDP brute-force observed in ransomware campaigns, nation-state activity, (6) Prevention: RDP behind VPN/bastion, Network Level Authentication (NLA) only, firewall 3389, MFA for RDP.

- *Disproof:* RDP behind VPN/bastion, NLA enforced, 3389 firewalled, MFA required
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [learn.microsoft.com](https://learn.microsoft.com/en-us/remote/desktop-security/)

**S3 Bucket Open/Unrestricted Access: Misconfigured AWS S3 bucket allows public read/write of sensitive data**

S3 bucket exploitation chain: (1) S3 bucket configured with public-read or public-write ACL, (2) Attacker lists bucket contents via SDK or awscli, (3) Downloads sensitive files, credentials, database backups, (4) Uploads malicious files or replaces existing content, (5) Tools: aws s3 ls, s3recon, BucketScout, (6) Real-world: Thousands of public S3 buckets with credentials, keys, PHI exposed, (7) Prevention: Private buckets only, explicit deny policies, block public access settings, resource-based policies review.

- *Disproof:* S3 bucket private access only, block public access settings enabled, bucket policies deny public access
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)

**VNC Server Exposed on Internet: Unauthorized VNC access allows graphical system control**

VNC exposure chain: (1) VNC server (port 5900+) exposed on internet, (2) Attacker connects without auth or with default credentials, (3) Gains graphical desktop control, can upload download files, execute commands, (4) Tools: vnc-viewer, custom VNC scanners, (5) Real-world: VNC exposed in IoT, ransomware GUI access observed, (6) Prevention: VPN only, strong auth, disable VNC on public interfaces, firewall 5900+.

- *Disproof:* VNC behind VPN, strong auth enabled, disabled on public interfaces, firewall 5900+
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [ncsc.gov.uk](https://www.ncsc.gov.uk/information/guidance/vnc-security)

**A service exposed on an unexpected port is identified by matching its banner and behaviour to a known product, which is what makes the correct next step discoverable.**

In practice on HTB this shows up as: | **Command** | **Description** |
| ---- | ---- |
| `sudo nmap --script ms-sql-info,ms-sql-empty-password,ms-sql-xp-cmdshell,ms-sql-config,ms-sql-ntlm-info,ms-sql-tables,ms-sql-hasdbaccess,ms-sql-dac,ms-sql-dump-hashes --script-args mssql.instance-port=1433,mssql.username=sa,mssql.password=,mssql.instance-name=MSSQLSERVER -sV -p 1433 <IP>` | Nmap port scan |
| `mssqlclient.py <user>@<FQDN/IP> -windows-auth` | Log in to the MSSQL server using Windows authentication. |
| `SQL> select name from sys.databases` | Select databases in mssqlclient |

Write-up provenance: ajcriado/htb-writeups :: Academy/CPTS/Content Summary/04. Footprinting.md (1810 words, classified network).

- *Disproof:* Refuted when the service returns no banner and no identifiable protocol behaviour, leaving nothing to match against a known product.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/tactics/TA0001/); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/200.html); [raw.githubusercontent.com](https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md)

**DNS Zone Transfer: Misconfigured DNS allows full zone transfer revealing all internal hostnames and records**

DNS zone transfer chain: (1) DNS server allows AXFR (zone transfer) to any requester, (2) Attacker queries DNS server for full zone, (3) All internal hostnames, IP addresses, mail servers, CNAME records revealed, (4) Tools: dig axfr, dnsrecon, fierce, (5) Real-world: Zone transfers observed on misconfigured corporate DNS, (6) Prevention: Restrict AXFR to secondary servers only, use TSIG for zone authentication, network-level DNS access controls.

- *Disproof:* AXFR restricted to secondary servers only, or TSIG authentication required
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc5936); [sans.org](https://www.sans.org/top25-dangerous-computer-flaws/)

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

**HTTP/HTTPS Service Enumeration and Technology Detection: Identifying web servers, frameworks, CMS, and applications running on HTTP ports.**

HTTP service enumeration: 1) Banner grabbing (Server header, X-Powered-By); 2) Technology fingerprinting (Wappalyzer, WhatWeb, builtwith); 3) Directory/file enumeration (ffuf, gobuster, feroxbuster); 4) Virtual host discovery (vhost brute force); 5) API endpoint discovery (Swagger/OpenAPI, graphql); 6) SSL/TLS analysis (testssl.sh, sslyze). Tools: httpx (fast HTTP probing), whatweb, wafw00f (WAF detection), nuclei (template-based), feroxbuster (dirs), katana (crawling). Key ports: 80, 443, 8080, 8443, 8000, 8888, 9000, 9090, 3000, 4000, 5000, 7001, 7002, 8001, 8008, 8081, 8083, 8088, 8090, 8181, 8443, 8888, 9000, 9001, 9080, 9090, 9443.


References:
- httpx - Fast HTTP Probing: https://github.com/projectdiscovery/httpx (accessed 2026-12-05)
- nuclei - Template-based Vulnerability Scanner: https://github.com/projectdiscovery/nuclei (accessed 2026-12-05)


Key Quotes:
- httpx probes HTTP services at scale with technology detection and status codes.
- Nuclei templates cover 5000+ vulnerability checks including exposed panels, misconfigs, CVEs.


Evidence:
Tool output: httpx -l targets.txt -tech-detect -title -status-code -json
Reproduction: Probe HTTP ports with httpx; enumerate directories with feroxbuster; scan with nuclei templates

- *Evidence:* high_confidence — [github.com](https://github.com/projectdiscovery/httpx); [tool_output](local://tool_output)

**SSH Brute-Force on Exposed Service: Port 22 accessible, weak passwords allow account compromise**

SSH brute-force chain: (1) SSH (port 22) exposed on internet, (2) Attacker attempts password brute-force or key-based attacks, (3) Weak passwords compromised, (4) Tools: hydra, ssh-rupture, automated SSH scanners, (5) Real-world: SSH brute-force in initial access phase of ransomware, APTs, (6) Prevention: Key-based auth only, fail2ban, restrict to IP, disable password auth, MFA for SSH.

- *Disproof:* Key-based auth only, fail2ban active, password auth disabled, MFA for SSH
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [ncsc.gov.uk](https://www.ncsc.gov.uk/information/guidance/ssh-configuration-best-practice)

**SNMP Service Enumeration and Information Disclosure: Extracting system information via SNMP community strings (public/private) and MIB walking.**

SNMP (UDP 161) enumeration: 1) Community string brute (public, private, community, admin, snmp); 2) SNMPv1/v2c vs v3 detection; 3) MIB walking (snmpwalk) for system info: sysDescr, sysObjectID, interfaces, IP routes, ARP table, TCP/UDP listeners, processes, storage, software installed; 4) Cisco config extraction (snmpwalk ciscoConfigManEvent); 5) Windows SNMP: LAN Manager MIB for user/shares. Tools: snmpwalk, snmpcheck, onesixtyone (brute), nmap --script snmp-brute,snmp-info,snmp-interfaces,snmp-processes. Mitigation: SNMPv3 only, strong community strings, ACL restrict, disable if not needed.


References:
- Nmap SNMP Brute Force: https://nmap.org/nsedoc/scripts/snmp-brute.html (accessed 2026-12-05)
- SNMP Enumeration Script: https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh (accessed 2026-12-05)


Key Quotes:
- SNMP with default community strings (public/private) discloses full system topology: interfaces, routes, processes, software.
- Cisco devices expose running configuration via SNMP if not properly secured.


Evidence:
Tool output: snmpwalk -v2c -c public target + onesixtyone -c community.lst target
Reproduction: Brute community strings; walk MIBs for system info; extract Cisco config if applicable

- *Evidence:* high_confidence — [github.com](https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh); [nmap.org](https://nmap.org/nsedoc/scripts/snmp-brute.html); [tool_output](local://tool_output)

**Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis): Detecting database versions, default credentials, authentication bypasses, and data exposure.**

Common database ports: MySQL 3306, PostgreSQL 5432, MSSQL 1433, MongoDB 27017, Redis 6379, Oracle 1521. Enumeration: 1) Version detection (nmap -sV, mysql_info, ms-sql-info); 2) Default creds (root:root, sa:sa, postgres:postgres, admin:admin); 3) Auth bypass (MySQL skip-grant-tables, MSSQL xp_cmdshell, MongoDB no auth); 4) Info disclosure (version, user list, db list); 5) Dangerous features (LOAD_FILE, INTO OUTFILE, xp_cmdshell, mongodump). Tools: nmap --script mysql-*,ms-sql-*,mongodb-*,redis-*; hydra/medusa for brute; sqlmap for SQLi; redis-cli for Redis. Mitigation: Bind to localhost, strong passwords, disable remote root/sa, disable dangerous features, TLS.


References:
- Nmap MySQL Enumeration Scripts: https://nmap.org/nsedoc/scripts/mysql-info.html (accessed 2026-12-05)
- Nmap MSSQL Enumeration Scripts: https://nmap.org/nsedoc/scripts/ms-sql-info.html (accessed 2026-12-05)


Key Quotes:
- Exposed databases are a critical risk - default creds, no auth, and dangerous features enable full compromise.
- MongoDB 27017 and Redis 6379 frequently exposed without authentication in cloud environments.


Evidence:
Tool output: nmap --script mysql-info,mysql-users,mysql-databases -p 3306
Reproduction: Enumerate each database service for version, auth status, default creds, and info disclosure

- *Evidence:* supported — [nmap.org](https://nmap.org/nsedoc/scripts/mysql-info.html); [tool_output](local://tool_output)

**Docker/Kubernetes Exposed API Enumeration: Detecting exposed Docker daemon (2375/2376), Kubernetes API (6443/8443), Kubelet (10250), and etcd (2379).**

Container orchestration exposure: 1) Docker API (2375 unencrypted, 2376 TLS) - container list, exec, image pull, host access via privileged containers; 2) Kubernetes API server (6443) - full cluster control if auth bypassed; 3) Kubelet (10250/10255) - pod exec, logs, specs; 4) etcd (2379) - cluster state, secrets; 5) cAdvisor (4194) - container metrics; 6) Docker Registry (5000) - image pull/push. Tools: nmap --script docker-version,kubelet-enum; kube-hunter; kubectl auth can-i; docker -H tcp://target:2375 ps. Critical: Docker API + privileged container = host root. Mitigation: TLS auth, network policies, RBAC, firewall, disable anonymous auth.


References:
- kube-hunter - Kubernetes Penetration Testing: https://github.com/aquasecurity/kube-hunter (accessed 2026-12-05)
- Docker Daemon Security: https://docs.docker.com/engine/security/protect-access/ (accessed 2026-12-05)


Key Quotes:
- Exposed Docker API (port 2375) allows full container and host compromise via privileged containers.
- Kubernetes API server anonymous access (--anonymous-auth=true) grants full cluster access.


Evidence:
Tool output: docker -H tcp://target:2375 ps + kube-hunter --remote target
Reproduction: Check Docker/K8s ports for anonymous access; enumerate containers/pods/secrets

- *Evidence:* supported — [docs.docker.com](https://docs.docker.com/engine/security/protect-access/); [github.com](https://github.com/aquasecurity/kube-hunter); [tool_output](local://tool_output)

**RDP Service Enumeration and BlueKeep/DejaBlue Detection: Detecting RDP exposure, version, encryption level, and critical vulnerabilities (BlueKeep CVE-2019-0708).**

RDP (port 3389) enumeration: 1) Protocol detection (nmap rdp-enum-encryption, rdp-vuln-ms12-020); 2) NLA (Network Level Authentication) status; 3) Certificate extraction (rdpy, nmap ssl-cert); 4) BlueKeep (CVE-2019-0708) - RCE pre-auth; 5) DejaBlue (CVE-2019-1181/1182); 6) RDP brute force (hydra, crowbar, nmap rdp-brute). Tools: nmap --script rdp-*, rdpy-rdpcheck, xfreerdp for connection test. Detection: Event ID 4625 logon type 10 (remote interactive), 4624 success. Mitigation: NLA enabled, RDP Gateway, VPN only, restrict IPs, patch BlueKeep/DejaBlue, CredSSP encryption oracle remediation (CVE-2018-0886).


References:
- Nmap RDP Vulnerability Scripts: https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html (accessed 2026-12-05)
- rdpy - RDP Protocol Implementation: https://github.com/citronneur/rdpy (accessed 2026-12-05)


Key Quotes:
- BlueKeep (CVE-2019-0708) is a pre-auth RCE in RDP - wormable, critical severity.
- NLA (Network Level Authentication) mitigates pre-auth RDP exploits.


Evidence:
Tool output: nmap --script rdp-enum-encryption,rdp-vuln-ms12-020 -p 3389
Reproduction: Scan RDP for encryption level, NLA status, and BlueKeep/DejaBlue vulnerabilities

- *Evidence:* supported — [github.com](https://github.com/citronneur/rdpy); [nmap.org](https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html); [tool_output](local://tool_output)

**Comprehensive Service Enumeration with Nmap: Full port scanning, service version detection, and script-based enumeration for attack surface mapping.**

Nmap remains the gold standard for service enumeration. Key scans: 1) TCP SYN scan (-sS) top 1000 ports; 2) Full TCP connect (-sT) for non-root; 3) UDP scan (-sU) for DNS, SNMP, NTP; 4) Service version detection (-sV) with intensity 0-9; 5) NSE scripts (--script vuln,auth,default) for CVE detection; 6) OS fingerprinting (-O). Output formats: -oN normal, -oX XML, -oG grepable, -oJ JSON. For bug bounty: masscan for initial discovery (10M pps), then nmap for detail. Tools: nmap, masscan, rustscan (faster SYN), naabu (Go port scanner).


References:
- Nmap Reference Guide: https://nmap.org/book/man.html (accessed 2026-12-05)
- RustScan - Faster Port Scanning: https://github.com/RustScan/RustScan (accessed 2026-12-05)


Key Quotes:
- Nmap service version detection (-sV) interrogates open ports to determine service name and version.
- NSE scripts automate vulnerability detection, brute force, and information gathering.


Evidence:
Tool output: nmap -sS -sV --script vuln,auth -oA scan_target
Reproduction: Run comprehensive nmap scan against target; parse XML for service versions and vuln script output

- *Evidence:* supported — [github.com](https://github.com/RustScan/RustScan); [nmap.org](https://nmap.org/book/man.html); [tool_output](local://tool_output)

**SMB Service Enumeration and Share/Session/Null Session Analysis: Enumerating SMB shares, sessions, users, groups, and null session capabilities for lateral movement prep.**

SMB (ports 139, 445) enumeration: 1) Share enumeration (smbclient -L, enum4linux-ng, nmap smb-enum-shares); 2) Null session (anonymous) access test; 3) User/group enumeration (RPC, SMB, LDAP); 4) Session enumeration (who's logged on); 5) Password policy query; 6) SMB signing status; 7) SMB version (v1/v2/v3); 8) Vulnerability checks (EternalBlue MS17-010, SMBGhost CVE-2020-0796). Tools: enum4linux-ng (comprehensive), nmap --script smb-*, crackmapexec smb, smbmap, rpcclient. Key: null sessions on legacy/AD allow user/group/share enum without creds. Mitigation: Disable SMBv1, enable SMB signing, restrict null sessions (RestrictAnonymous=1), patch EternalBlue/SMBGhost.


References:
- enum4linux-ng - Modern SMB Enumeration: https://github.com/cddmp/enum4linux-ng (accessed 2026-12-05)
- CrackMapExec - SMB Enumeration: https://github.com/byt3bl33d3r/CrackMapExec (accessed 2026-12-05)


Key Quotes:
- Null sessions (anonymous SMB) allow user/group/share enumeration without credentials on misconfigured systems.
- EternalBlue (MS17-010) and SMBGhost (CVE-2020-0796) are wormable RCE vulnerabilities in SMB.


Evidence:
Tool output: enum4linux-ng -A target + crackmapexec smb target --shares --users --groups
Reproduction: Run full SMB enumeration; check null session access; identify writable shares and logged-on users

- *Evidence:* supported — [github.com](https://github.com/cddmp/enum4linux-ng); [tool_output](local://tool_output)

**SSH Service Enumeration and Weak Configuration Detection: Detecting SSH versions, supported algorithms, authentication methods, and misconfigurations.**

SSH enumeration: 1) Version banner (SSH-2.0-OpenSSH_8.9); 2) Algorithm negotiation (ssh-audit.py, nmap ssh2-enum-algos); 3) Authentication methods (publickey, password, keyboard-interactive, gssapi); 4) User enumeration (timing attacks, auth log analysis); 5) Weak configs: PermitRootLogin yes, PasswordAuthentication yes, weak ciphers/MACs/key exchange; 6) SSH key scanning (ssh-keyscan). Tools: ssh-audit.py, nmap --script ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,sshv1; Metasploit auxiliary/scanner/ssh/ssh_version. Default creds: cisco:cisco, admin:admin, root:root, ubuntu:ubuntu, ec2-user:ec2-user. Mitigation: Disable root login, enforce key auth, strong ciphers, fail2ban, non-standard port.


References:
- ssh-audit.py - SSH Configuration Auditor: https://github.com/jtesta/ssh-audit (accessed 2026-12-05)
- Nmap SSH Algorithm Enumeration: https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html (accessed 2026-12-05)


Key Quotes:
- ssh-audit.py checks SSH server configuration against security best practices.
- Weak SSH configs: root login enabled, password auth, deprecated ciphers (arcfour, blowfish).


Evidence:
Tool output: ssh-audit.py target + nmap --script ssh2-enum-algos,ssh-auth-methods
Reproduction: Audit SSH configuration; test authentication methods; check for default credentials

- *Evidence:* supported — [github.com](https://github.com/jtesta/ssh-audit); [nmap.org](https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html); [tool_output](local://tool_output)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities); [shodan.io](https://www.shodan.io/search?query=elasticsearch)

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
