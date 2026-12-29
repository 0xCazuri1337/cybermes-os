# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 135 (supported 28), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 20:36 — 48 diff lines
- items: 144 (supported 35), FP rules 8, chains 1, state mature

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 135 items, 28 supported, 8 FP rules, 1 chains
+> evidence: 144 items, 35 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
@@ -46,6 +46,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 1 duplicate row(s))_
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=elasticsearch>
 - A service exposed on an unexpected port is identified by matching its banner and behaviour to a known product, which is what makes the correct next step discoverable.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the service returns no banner and no identifiable protocol behaviour, leaving nothing to match against a known product.
   - Sources: <https://attack.mitre.org/tactics/TA0001/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md>
@@ -61,9 +63,27 @@
 - CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
+- Debug Endpoints Active on Production Server: Unprotected debug/vendor endpoints expose server configuration and internal APIs  _(merged 1 duplicate row(s))_
+  - **Disproof:** Debug endpoints are removed in production, or access is restricted by IP/authentication
+  - Sources: <https://owasp.org/www-community/attacks/Debug_Endpoints> · <https://www.cisa.gov/known-exploited-vulnerabilities>
+- Default Credentials on Exposed Services: Well-known default credentials (admin/admin, root/root) allow unauthorized access  _(merged 1 duplicate row(s))_
+  - **Disproof:** Default credentials changed on first deployment, or credential management in place
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=default+credential>
+- MongoDB Exposed on Internet: Unauthenticated MongoDB instances accessible without authentication  _(merged 1 duplicate row(s))_
+  - **Disproof:** MongoDB authentication enabled, bound to localhost, firewall restricts 27017
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=mongodb+27017>
+- RDP Open on Internet: Remote Desktop Protocol accessible without VPN or bastion host  _(merged 1 duplicate row(s))_
+  - **Disproof:** RDP behind VPN/bastion, NLA enforced, 3389 firewalled, MFA required
+  - Sources: <https://learn.microsoft.com/en-us/remote/desktop-security/> · <https://www.cisa.gov/known-exploited-vulnerabilities>
+- SSH Brute-Force on Exposed Service: Port 22 accessible, weak passwords allow account compromise  _(merged 1 duplicate row(s))_
+  - **Disproof:** Key-based auth only, fail2ban active, password auth disabled, MFA for SSH
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/ssh-configuration-best-practice>
 - Treat unexpected HA failovers or appliance restarts on internet-facing Gateways within the same time window as supporting evidence of potential exploitation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when an unexpected HA failover or appliance restart occurs in the same window with no exploitation indicators such as NSPPE crash, pitboss failure, or new .sig files. Settle it by correlating the failover timestamps with those signals; if the failover is isolated and none of the exploitation markers appear, it is not supporting evidence of exploitation.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
+- VNC Server Exposed on Internet: Unauthorized VNC access allows graphical system control  _(merged 1 duplicate row(s))_
+  - **Disproof:** VNC behind VPN, strong auth enabled, disabled on public interfaces, firewall 5900+
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/vnc-security>
 
 ## Tests
 
```

## 2026-12-05 21:32 — 41 diff lines
- items: 144 (supported 38), FP rules 8, chains 1, state mature

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 144 items, 35 supported, 8 FP rules, 1 chains
+> evidence: 144 items, 38 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
@@ -63,6 +63,9 @@
 - CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
+- DNS Zone Transfer: Misconfigured DNS allows full zone transfer revealing all internal hostnames and records  _(merged 1 duplicate row(s))_
+  - **Disproof:** AXFR restricted to secondary servers only, or TSIG authentication required
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc5936> · <https://www.sans.org/top25-dangerous-computer-flaws/>
 - Debug Endpoints Active on Production Server: Unprotected debug/vendor endpoints expose server configuration and internal APIs  _(merged 1 duplicate row(s))_
   - **Disproof:** Debug endpoints are removed in production, or access is restricted by IP/authentication
   - Sources: <https://owasp.org/www-community/attacks/Debug_Endpoints> · <https://www.cisa.gov/known-exploited-vulnerabilities>
@@ -75,6 +78,9 @@
 - RDP Open on Internet: Remote Desktop Protocol accessible without VPN or bastion host  _(merged 1 duplicate row(s))_
   - **Disproof:** RDP behind VPN/bastion, NLA enforced, 3389 firewalled, MFA required
   - Sources: <https://learn.microsoft.com/en-us/remote/desktop-security/> · <https://www.cisa.gov/known-exploited-vulnerabilities>
+- S3 Bucket Open/Unrestricted Access: Misconfigured AWS S3 bucket allows public read/write of sensitive data  _(merged 1 duplicate row(s))_
+  - **Disproof:** S3 bucket private access only, block public access settings enabled, bucket policies deny public access
+  - Sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html> · <https://www.cisa.gov/known-exploited-vulnerabilities>
 - SSH Brute-Force on Exposed Service: Port 22 accessible, weak passwords allow account compromise  _(merged 1 duplicate row(s))_
   - **Disproof:** Key-based auth only, fail2ban active, password auth disabled, MFA for SSH
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/ssh-configuration-best-practice>
@@ -84,6 +90,9 @@
 - VNC Server Exposed on Internet: Unauthorized VNC access allows graphical system control  _(merged 1 duplicate row(s))_
   - **Disproof:** VNC behind VPN, strong auth enabled, disabled on public interfaces, firewall 5900+
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/vnc-security>
+- WebDAV Enabled on Server: Misconfigured WebDAV allows unauthorized file read/write on web server  _(merged 1 duplicate row(s))_
+  - **Disproof:** WebDAV is disabled, restricted to internal networks, or WAF blocks WebDAV methods
+  - Sources: <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/> · <https://owasp.org/www-community/attacks/Web_DAV>
 
 ## Tests
 
```

## 2026-12-06 00:36 — 211 diff lines
- items: 11 (supported 11), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,173 +15,49 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 144 items, 38 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
 
 **Also called:** exposed service, exposed services, remote services, internet facing service, management interface exposure
 
 
-## Prerequisites (do not start without these)
-
-- Internet-facing building management and CPS devices commonly ship with unmanaged third-party remote access tooling and open network ports, which is the precondition that turns an exposed-services finding into a lateral-movement entry point.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An inventory showing these CPS environments with no third-party remote access agents and no non-essential open ports would refute the claim for that estate.
-  - Sources: <https://labs.watchtowr.com/here-we-go-again-citrix-netscaler-dtls-preauth-memory-overflow-cve-2026-88772/> · <https://www.claroty.com/blog/claroty-team82-state-of-cps-security-2025-report-building-management-system-exposures>
-- No exposed service claim is valid until external reachability is proven from outside the perimeter, because an internal-only listener is not exposed regardless of its configuration.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the external probe is refused or times out while the internal probe succeeds; then the service is internal and the exposure claim must be withdrawn.
-  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
-
-## Recon signals (where to look)
-
-- Connection volume to an external remote service from many distinct addresses is the signal of exposure being probed, because legitimate users connect from a narrow address set.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every connection originates from documented user or partner address ranges; then the volume is legitimate use, not probing.
-  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- Continued operator access carried over a legitimate service with no new listening port open is an early observable for tunnelling that no new-port rule will ever fire on.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the remote-access exposure is attributable to an approved corporate tunnel service whose domain is on the sanctioned allowlist and whose client was deployed by the platform team, then the session is sanctioned remote access and the tunnelling hypothesis is invalidated.
-  - Sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/>
-- Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-
 ## Techniques (what to change)
 
-- :  _(merged 1 duplicate row(s))_
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=elasticsearch>
-- A service exposed on an unexpected port is identified by matching its banner and behaviour to a known product, which is what makes the correct next step discoverable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the service returns no banner and no identifiable protocol behaviour, leaving nothing to match against a known product.
-  - Sources: <https://attack.mitre.org/tactics/TA0001/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md>
-- Adversaries leverage external-facing remote services for initial access, because an internet-reachable service accepts connections from anyone who can reach it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the service is not externally reachable or refuses unauthenticated connections; then it is not an external initial access path.
-  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
-- CVE-2019-11043 is an out-of-bounds write in PHP-FPM's FastCGI path handling: NVD records that in PHP 7.1.x before 7.1.33, 7.2.x before 7.2.24, and 7.3.x before 7.3.11, certain FPM configurations allow a write past allocated buffers into FCGI protocol data, opening remote code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when the target runs a fixed PHP release, uses a non-FPM SAPI, or its FPM configuration does not expose the FCGI path described by the CVE; a banner match without the vulnerable path is only a version observation.
-  - Sources: <https://cwe.mitre.org/data/definitions/787.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11043>
-- CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
-  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384>
-- CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
-  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
-- DNS Zone Transfer: Misconfigured DNS allows full zone transfer revealing all internal hostnames and records  _(merged 1 duplicate row(s))_
-  - **Disproof:** AXFR restricted to secondary servers only, or TSIG authentication required
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc5936> · <https://www.sans.org/top25-dangerous-computer-flaws/>
-- Debug Endpoints Active on Production Server: Unprotected debug/vendor endpoints expose server configuration and internal APIs  _(merged 1 duplicate row(s))_
-  - **Disproof:** Debug endpoints are removed in production, or access is restricted by IP/authentication
-  - Sources: <https://owasp.org/www-community/attacks/Debug_Endpoints> · <https://www.cisa.gov/known-exploited-vulnerabilities>
-- Default Credentials on Exposed Services: Well-known default credentials (admin/admin, root/root) allow unauthorized access  _(merged 1 duplicate row(s))_
-  - **Disproof:** Default credentials changed on first deployment, or credential management in place
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=default+credential>
-- MongoDB Exposed on Internet: Unauthenticated MongoDB instances accessible without authentication  _(merged 1 duplicate row(s))_
-  - **Disproof:** MongoDB authentication enabled, bound to localhost, firewall restricts 27017
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=mongodb+27017>
-- RDP Open on Internet: Remote Desktop Protocol accessible without VPN or bastion host  _(merged 1 duplicate row(s))_
-  - **Disproof:** RDP behind VPN/bastion, NLA enforced, 3389 firewalled, MFA required
-  - Sources: <https://learn.microsoft.com/en-us/remote/desktop-security/> · <https://www.cisa.gov/known-exploited-vulnerabilities>
-- S3 Bucket Open/Unrestricted Access: Misconfigured AWS S3 bucket allows public read/write of sensitive data  _(merged 1 duplicate row(s))_
-  - **Disproof:** S3 bucket private access only, block public access settings enabled, bucket policies deny public access
-  - Sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html> · <https://www.cisa.gov/known-exploited-vulnerabilities>
-- SSH Brute-Force on Exposed Service: Port 22 accessible, weak passwords allow account compromise  _(merged 1 duplicate row(s))_
-  - **Disproof:** Key-based auth only, fail2ban active, password auth disabled, MFA for SSH
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/ssh-configuration-best-practice>
-- Treat unexpected HA failovers or appliance restarts on internet-facing Gateways within the same time window as supporting evidence of potential exploitation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an unexpected HA failover or appliance restart occurs in the same window with no exploitation indicators such as NSPPE crash, pitboss failure, or new .sig files. Settle it by correlating the failover timestamps with those signals; if the failover is isolated and none of the exploitation markers appear, it is not supporting evidence of exploitation.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
-- VNC Server Exposed on Internet: Unauthorized VNC access allows graphical system control  _(merged 1 duplicate row(s))_
-  - **Disproof:** VNC behind VPN, strong auth enabled, disabled on public interfaces, firewall 5900+
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/vnc-security>
-- WebDAV Enabled on Server: Misconfigured WebDAV allows unauthorized file read/write on web server  _(merged 1 duplicate row(s))_
-  - **Disproof:** WebDAV is disabled, restricted to internal networks, or WAF blocks WebDAV methods
-  - Sources: <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/> · <https://owasp.org/www-community/attacks/Web_DAV>
-
-## Tests
-
-- An Internet-facing host that can be exploited for initial access proves an exposed service when the public-facing application is reachable and exploitable from outside.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the public-facing host is unreachable or not exploitable and the result matches the internal baseline, so no exposure was proven. The distinguishing check is the public host exploit result versus the baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0001/> · <https://nmap.org/docs.html>
-- An exposed service test compares an unauthenticated probe against an authenticated request, because identical rejection proves authentication is enforced.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the unauthenticated request is rejected while the authenticated request succeeds; then authentication is enforced and no exposure is proven.
-  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
-- An exposed service test verifies exposure by comparing an external probe response and service banner against an internal-only baseline where the port is closed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a service that is merely installed from one that is publicly exposed.
-  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/>
-- Exposed service is proved by a port scan that shows a listening port open on an internet-facing host that should not be exposed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the port scan shows the port closed or filtered and a follow-up connection attempt fails, so no exposed service is listening.
-  - Sources: <https://attack.mitre.org/tactics/TA0001/> · <https://nmap.org/docs.html>
-- Service banner disclosure is proved by connecting to an exposed port and receiving a banner that names the service and version.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the connection returns no banner or only a generic greeting with no service or version information.
-  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://nmap.org/docs.html>
-
-## Validation bar (how to prove it)
-
-- An admin panel exposure validation requests the panel without credentials and compares it against an authenticated request, because only unauthenticated reach proves administrative exposure.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the unauthenticated request is rejected and only the authenticated request reaches the panel; then administrative access is not exposed.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
-- Nmap as a network scanning tool that connects using OpenSSL and RPC bruteforcing proves exposed service discovery when it enumerates listeners through encryption-tolerant probes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an Nmap scan discovers no listeners beyond the baseline with no scan, so no exposure was discovered. The distinguishing check is the scanned ports versus the baseline.
-  - Sources: <https://attack.mitre.org/tactics/TA0001/> · <https://nmap.org/docs.html>
-
-## False-positive rules (when to reject it)
-
-- A service on a public port does not prove the service is exposed to attack, because exposure requires anomalous behaviour or a matched advisory beyond the public port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the benign request produces anomalous behaviour or the version matches an advisory; then the public service shows attack exposure.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc6335.html> · <https://nmap.org/docs.html>
-- An SSH service answering on an unusual high TCP port on a consumer or edge device is a vendor port-forward feature, not attacker persistence; the discriminator is whether the port serves the vendor's own management tunnel rather than a general-purpose login.  _(merged 1 duplicate row(s))_
... (truncated)
```

## 2026-12-06 00:39 — 63 diff lines
- items: 19 (supported 19), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 11 items, 11 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 19 items, 19 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
 
@@ -28,15 +28,27 @@
 - Ansible AWX/Tower (port 80/443) exposed with default admin password or weak API tokens allows infrastructure-wide command execution  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://access.redhat.com/documentation/en-us/red_hat_ansible_automation_platform/2.4/html/automation_controller_administration_guide/security> · <https://ansible.readthedocs.io/projects/awx/en/latest/api/authentication/> · <https://ansible.readthedocs.io/projects/awx/en/latest/installation/>
+- Comprehensive Service Enumeration with Nmap  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://github.com/RustScan/RustScan> · <https://nmap.org/book/man.html> · <local://tool_output>
+- Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis)  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://tool_output>
 - Docker Engine API (port 2375/2376) exposed to internet without authentication allows full container orchestration and host compromise  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://docs.docker.com/engine/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736> · <https://unit42.paloaltonetworks.com/docker-api-attack/>
+- Docker/Kubernetes Exposed API Enumeration  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/aquasecurity/kube-hunter> · <local://tool_output>
 - Elasticsearch (port 9200/9300) exposed without authentication allows full data access, cluster manipulation, and potential RCE via scripting  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nvd.nist.gov/vuln/detail/CVE-2019-XXXX> · <https://www.cisa.gov/sites/default/files/publications/elasticsearch-security_508.pdf> · <https://www.elastic.co/blog/elasticsearch-ransomware>
 - GitLab (port 80/443) with exposed Container Registry and weak permissions allows supply chain compromise via malicious image injection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://about.gitlab.com/blog/2023/05/02/gitlab-supply-chain-security/> · <https://docs.gitlab.com/ee/user/packages/container_registry/> · <https://docs.gitlab.com/runner/security/>
+- HTTP/HTTPS Service Enumeration and Technology Detection  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://tool_output>
 - HashiCorp Consul (port 8500) exposed with UI and API allows service discovery manipulation, config extraction, and ACL bypass  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://developer.hashicorp.com/consul/docs/connect> · <https://developer.hashicorp.com/consul/docs/security/acl> · <https://developer.hashicorp.com/consul/tutorials/security/harden-consul>
@@ -55,9 +67,21 @@
 - Prometheus (port 9090) and Alertmanager (port 9093) exposed with remote write enabled allows metric manipulation and potential RCE via alert webhook injection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://grafana.com/docs/grafana/latest/administration/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://prometheus.io/docs/alerting/latest/configuration/#webhook_config>
+- RDP Service Enumeration and BlueKeep/DejaBlue Detection  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://tool_output>
 - Redis (port 6379) exposed without authentication allows data theft, key manipulation, and RCE via module loading or cron injection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nvd.nist.gov/vuln/detail/CVE-2022-XXXX> · <https://redis.io/topics/security> · <https://redis.io/topics/security#ssh-key-planting>
+- SMB Service Enumeration and Share/Session/Null Session Analysis  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/cddmp/enum4linux-ng> · <local://tool_output>
+- SNMP Service Enumeration and Information Disclosure  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://tool_output>
+- SSH Service Enumeration and Weak Configuration Detection  _(merged 1 duplicate row(s))_
+  - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
+  - Sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://tool_output>
 
 
 ## Hunt procedure
```

## 2026-12-06 03:22 — 65 diff lines
- items: 20 (supported 20), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 19 items, 19 supported, 0 FP rules, 0 chains
+> evidence: 20 items, 20 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
@@ -31,15 +31,18 @@
 - Comprehensive Service Enumeration with Nmap  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://github.com/RustScan/RustScan> · <https://nmap.org/book/man.html> · <local://tool_output>
+- Comprehensive service enumeration with Nmap reveals attack surface including open ports, service versions, and vulnerabilities  _(merged 1 duplicate row(s))_
+  - **Disproof:** All ports filtered, no services exposed, host-based firewall blocking scans, port knocking required
+  - Sources: <local://nmap-nse-scripts> · <local://nmap-ref-guide> · <local://rustscan-github>
 - Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis)  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://tool_output>
+  - Sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://exposed-db-risks>
 - Docker Engine API (port 2375/2376) exposed to internet without authentication allows full container orchestration and host compromise  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://docs.docker.com/engine/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736> · <https://unit42.paloaltonetworks.com/docker-api-attack/>
 - Docker/Kubernetes Exposed API Enumeration  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/aquasecurity/kube-hunter> · <local://tool_output>
+  - Sources: <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/aquasecurity/kube-hunter> · <local://docker-daemon-security>
 - Elasticsearch (port 9200/9300) exposed without authentication allows full data access, cluster manipulation, and potential RCE via scripting  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nvd.nist.gov/vuln/detail/CVE-2019-XXXX> · <https://www.cisa.gov/sites/default/files/publications/elasticsearch-security_508.pdf> · <https://www.elastic.co/blog/elasticsearch-ransomware>
@@ -48,7 +51,7 @@
   - Sources: <https://about.gitlab.com/blog/2023/05/02/gitlab-supply-chain-security/> · <https://docs.gitlab.com/ee/user/packages/container_registry/> · <https://docs.gitlab.com/runner/security/>
 - HTTP/HTTPS Service Enumeration and Technology Detection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://tool_output>
+  - Sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://httpx-github>
 - HashiCorp Consul (port 8500) exposed with UI and API allows service discovery manipulation, config extraction, and ACL bypass  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://developer.hashicorp.com/consul/docs/connect> · <https://developer.hashicorp.com/consul/docs/security/acl> · <https://developer.hashicorp.com/consul/tutorials/security/harden-consul>
@@ -69,19 +72,19 @@
   - Sources: <https://grafana.com/docs/grafana/latest/administration/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://prometheus.io/docs/alerting/latest/configuration/#webhook_config>
 - RDP Service Enumeration and BlueKeep/DejaBlue Detection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://tool_output>
+  - Sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://nla-mitigation>
 - Redis (port 6379) exposed without authentication allows data theft, key manipulation, and RCE via module loading or cron injection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nvd.nist.gov/vuln/detail/CVE-2022-XXXX> · <https://redis.io/topics/security> · <https://redis.io/topics/security#ssh-key-planting>
 - SMB Service Enumeration and Share/Session/Null Session Analysis  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/cddmp/enum4linux-ng> · <local://tool_output>
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/cddmp/enum4linux-ng> · <local://crackmapexec-github>
 - SNMP Service Enumeration and Information Disclosure  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://tool_output>
+  - Sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://cisco-snmp-config>
 - SSH Service Enumeration and Weak Configuration Detection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://tool_output>
+  - Sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://nmap-ssh-enum>
 
 
 ## Hunt procedure
```

## 2026-12-06 05:17 — 21 diff lines
- items: 22 (supported 21), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 20 items, 20 supported, 0 FP rules, 0 chains
+> evidence: 22 items, 21 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
@@ -25,6 +25,9 @@
 
 ## Techniques (what to change)
 
+- API Reconnaissance: discover and enumerate API endpoints, schemas, and authentication mechanisms  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disable introspection, authenticate schema access, rate limit per identity, remove deprecated versions
+  - Sources: <local://api-rate-limit-testing> · <local://graphql-introspection> · <local://grpc-reflection>
 - Ansible AWX/Tower (port 80/443) exposed with default admin password or weak API tokens allows infrastructure-wide command execution  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://access.redhat.com/documentation/en-us/red_hat_ansible_automation_platform/2.4/html/automation_controller_administration_guide/security> · <https://ansible.readthedocs.io/projects/awx/en/latest/api/authentication/> · <https://ansible.readthedocs.io/projects/awx/en/latest/installation/>
```

## 2026-12-06 05:38 — 11 diff lines
- items: 23 (supported 21), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 22 items, 21 supported, 0 FP rules, 0 chains
+> evidence: 23 items, 21 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
```

## 2026-12-06 10:00 — 38 diff lines
- items: 23 (supported 21), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -36,7 +36,7 @@
   - Sources: <https://github.com/RustScan/RustScan> · <https://nmap.org/book/man.html> · <local://tool_output>
 - Comprehensive service enumeration with Nmap reveals attack surface including open ports, service versions, and vulnerabilities  _(merged 1 duplicate row(s))_
   - **Disproof:** All ports filtered, no services exposed, host-based firewall blocking scans, port knocking required
-  - Sources: <local://nmap-nse-scripts> · <local://nmap-ref-guide> · <local://rustscan-github>
+  - Sources: <local://masscan-github> · <local://naabu-github> · <local://nmap-nse-scripts>
 - Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis)  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://exposed-db-risks>
@@ -54,7 +54,7 @@
   - Sources: <https://about.gitlab.com/blog/2023/05/02/gitlab-supply-chain-security/> · <https://docs.gitlab.com/ee/user/packages/container_registry/> · <https://docs.gitlab.com/runner/security/>
 - HTTP/HTTPS Service Enumeration and Technology Detection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://httpx-github>
+  - Sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://feroxbuster-github>
 - HashiCorp Consul (port 8500) exposed with UI and API allows service discovery manipulation, config extraction, and ACL bypass  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://developer.hashicorp.com/consul/docs/connect> · <https://developer.hashicorp.com/consul/docs/security/acl> · <https://developer.hashicorp.com/consul/tutorials/security/harden-consul>
@@ -75,7 +75,7 @@
   - Sources: <https://grafana.com/docs/grafana/latest/administration/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://prometheus.io/docs/alerting/latest/configuration/#webhook_config>
 - RDP Service Enumeration and BlueKeep/DejaBlue Detection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://nla-mitigation>
+  - Sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://credssp-remediation>
 - Redis (port 6379) exposed without authentication allows data theft, key manipulation, and RCE via module loading or cron injection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nvd.nist.gov/vuln/detail/CVE-2022-XXXX> · <https://redis.io/topics/security> · <https://redis.io/topics/security#ssh-key-planting>
@@ -87,7 +87,7 @@
   - Sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://cisco-snmp-config>
 - SSH Service Enumeration and Weak Configuration Detection  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
-  - Sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://nmap-ssh-enum>
+  - Sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://fail2ban-github>
 
 
 ## Hunt procedure
```

## 2026-12-06 15:50 — 21 diff lines
- items: 23 (supported 22), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 23 items, 21 supported, 0 FP rules, 0 chains
+> evidence: 23 items, 22 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: fp_rules, chain, skill
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
@@ -37,6 +37,9 @@
 - Comprehensive service enumeration with Nmap reveals attack surface including open ports, service versions, and vulnerabilities  _(merged 1 duplicate row(s))_
   - **Disproof:** All ports filtered, no services exposed, host-based firewall blocking scans, port knocking required
   - Sources: <local://masscan-github> · <local://naabu-github> · <local://nmap-nse-scripts>
+- Content Discovery: enumerate web application directories, files, and API endpoints via brute force and crawling  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disable directory listing, remove backup files, restrict sensitive paths, WAF rate limiting, consistent 404
+  - Sources: <local://dirsearch> · <local://feroxbuster> · <local://gau>
 - Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis)  _(merged 1 duplicate row(s))_
   - **Disproof:** Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
   - Sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://exposed-db-risks>
```
