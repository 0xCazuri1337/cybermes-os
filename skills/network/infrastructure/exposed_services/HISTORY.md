# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 45 (supported 45), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 162 diff lines
- items: 45 (supported 45), FP rules 8, chains 1, state mature

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -2,7 +2,7 @@
 id: "exposed_services-hunting"
 name: "Exposed Remote Services"
 class_id: "exposed_services"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Exposed Remote Services in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -216,3 +216,150 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/infrastructure/exposed_services/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id exposed_services`
+
+
+## Purpose & Scope
+
+Hunting skill for **Exposed Remote Services** (class `exposed_services`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 45 curated items (45 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- Connection volume to an external remote service from many distinct addresses is the signal of exposure being probed, because legitimate users connect from a narrow address set.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every connection originates from documented user or partner address ranges; then the volume is legitimate use, not probing.
+  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Continued operator access carried over a legitimate service with no new listening port open is an early observable for tunnelling that no new-port rule will ever fire on.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the remote-access exposure is attributable to an approved corporate tunnel service whose domain is on the sanctioned allowlist and whose client was deployed by the platform team, then the session is sanctioned remote access and the tunnelling hypothesis is invalidated.
+  - Sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.nccgroup.com/research/nameless-and-shameless-ransomware-encryption-via-bitlocker/>
+- Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
+  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+
+
+## Prerequisites & Inputs
+
+- Internet-facing building management and CPS devices commonly ship with unmanaged third-party remote access tooling and open network ports, which is the precondition that turns an exposed-services finding into a lateral-movement entry point.  _(merged 1 duplicate row(s))_
+  - **Disproof:** An inventory showing these CPS environments with no third-party remote access agents and no non-essential open ports would refute the claim for that estate.
+  - Sources: <https://labs.watchtowr.com/here-we-go-again-citrix-netscaler-dtls-preauth-memory-overflow-cve-2026-88772/> · <https://www.claroty.com/blog/claroty-team82-state-of-cps-security-2025-report-building-management-system-exposures>
+- No exposed service claim is valid until external reachability is proven from outside the perimeter, because an internal-only listener is not exposed regardless of its configuration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the external probe is refused or times out while the internal probe succeeds; then the service is internal and the exposure claim must be withdrawn.
+  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A service exposed on an unexpected port is identified by matching its banner and behaviour to a known product, which is what makes the correct next step discoverable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service returns no banner and no identifiable protocol behaviour, leaving nothing to match against a known product.
+  - Sources: <https://attack.mitre.org/tactics/TA0001/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/04.%20Footprinting.md>
+- Adversaries leverage external-facing remote services for initial access, because an internet-reachable service accepts connections from anyone who can reach it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service is not externally reachable or refuses unauthenticated connections; then it is not an external initial access path.
+  - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
+- CVE-2019-11043 is an out-of-bounds write in PHP-FPM's FastCGI path handling: NVD records that in PHP 7.1.x before 7.1.33, 7.2.x before 7.2.24, and 7.3.x before 7.3.11, certain FPM configurations allow a write past allocated buffers into FCGI protocol data, opening remote code execution.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when the target runs a fixed PHP release, uses a non-FPM SAPI, or its FPM configuration does not expose the FCGI path described by the CVE; a banner match without the vulnerable path is only a version observation.
+  - Sources: <https://cwe.mitre.org/data/definitions/787.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11043>
+- CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
+  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384>
+- CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
+  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
+- Comprehensive Service Enumeration with Nmap: Full port scanning, service version detection, and script-based enumeration for attack surface mapping.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/RustScan/RustScan> · <https://nmap.org/book/man.html> · <local://tool_output>
+- DNS Zone Transfer: Misconfigured DNS allows full zone transfer revealing all internal hostnames and records  _(merged 1 duplicate row(s))_
+  - **Disproof:** AXFR restricted to secondary servers only, or TSIG authentication required
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc5936> · <https://www.sans.org/top25-dangerous-computer-flaws/>
+- Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis): Detecting database versions, default credentials, authentication bypasses, and data exposure.  _(merged 1 duplicate row(s))_
+  - Sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://tool_output>
+- Debug Endpoints Active on Production Server: Unprotected debug/vendor endpoints expose server configuration and internal APIs  _(merged 1 duplicate row(s))_
+  - **Disproof:** Debug endpoints are removed in production, or access is restricted by IP/authentication
+  - Sources: <https://owasp.org/www-community/attacks/Debug_Endpoints> · <https://www.cisa.gov/known-exploited-vulnerabilities>
+- Default Credentials on Exposed Services: Well-known default credentials (admin/admin, root/root) allow unauthorized access  _(merged 1 duplicate row(s))_
+  - **Disproof:** Default credentials changed on first deployment, or credential management in place
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=default+credential>
+- Docker/Kubernetes Exposed API Enumeration: Detecting exposed Docker daemon (2375/2376), Kubernetes API (6443/8443), Kubelet (10250), and etcd (2379).  _(merged 1 duplicate row(s))_
+  - Sources: <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/aquasecurity/kube-hunter> · <local://tool_output>
+- HTTP/HTTPS Service Enumeration and Technology Detection: Identifying web servers, frameworks, CMS, and applications running on HTTP ports.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://tool_output>
+- MongoDB Exposed on Internet: Unauthenticated MongoDB instances accessible without authentication  _(merged 1 duplicate row(s))_
+  - **Disproof:** MongoDB authentication enabled, bound to localhost, firewall restricts 27017
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.shodan.io/search?query=mongodb+27017>
+- RDP Open on Internet: Remote Desktop Protocol accessible without VPN or bastion host  _(merged 1 duplicate row(s))_
+  - **Disproof:** RDP behind VPN/bastion, NLA enforced, 3389 firewalled, MFA required
+  - Sources: <https://learn.microsoft.com/en-us/remote/desktop-security/> · <https://www.cisa.gov/known-exploited-vulnerabilities>
+- RDP Service Enumeration and BlueKeep/DejaBlue Detection: Detecting RDP exposure, version, encryption level, and critical vulnerabilities (BlueKeep CVE-2019-0708).  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://tool_output>
+- S3 Bucket Open/Unrestricted Access: Misconfigured AWS S3 bucket allows public read/write of sensitive data  _(merged 1 duplicate row(s))_
+  - **Disproof:** S3 bucket private access only, block public access settings enabled, bucket policies deny public access
+  - Sources: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html> · <https://www.cisa.gov/known-exploited-vulnerabilities>
+- SMB Service Enumeration and Share/Session/Null Session Analysis: Enumerating SMB shares, sessions, users, groups, and null session capabilities for lateral movement prep.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/cddmp/enum4linux-ng> · <local://tool_output>
+- SNMP Service Enumeration and Information Disclosure: Extracting system information via SNMP community strings (public/private) and MIB walking.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://tool_output>
+- SSH Brute-Force on Exposed Service: Port 22 accessible, weak passwords allow account compromise  _(merged 1 duplicate row(s))_
+  - **Disproof:** Key-based auth only, fail2ban active, password auth disabled, MFA for SSH
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/ssh-configuration-best-practice>
+- SSH Service Enumeration and Weak Configuration Detection: Detecting SSH versions, supported algorithms, authentication methods, and misconfigurations.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://tool_output>
+- Treat unexpected HA failovers or appliance restarts on internet-facing Gateways within the same time window as supporting evidence of potential exploitation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an unexpected HA failover or appliance restart occurs in the same window with no exploitation indicators such as NSPPE crash, pitboss failure, or new .sig files. Settle it by correlating the failover timestamps with those signals; if the failover is isolated and none of the exploitation markers appear, it is not supporting evidence of exploitation.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/most-reported-web-findings-of-2023>
+- VNC Server Exposed on Internet: Unauthorized VNC access allows graphical system control  _(merged 1 duplicate row(s))_
+  - **Disproof:** VNC behind VPN, strong auth enabled, disabled on public interfaces, firewall 5900+
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities> · <https://www.ncsc.gov.uk/information/guidance/vnc-security>
+- WebDAV Enabled on Server: Misconfigured WebDAV allows unauthorized file read/write on web server  _(merged 1 duplicate row(s))_
+  - **Disproof:** WebDAV is disabled, restricted to internal networks, or WAF blocks WebDAV methods
+  - Sources: <https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/> · <https://owasp.org/www-community/attacks/Web_DAV>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
... (truncated)
```

## 2026-12-27 10:58 — 46 diff lines
- items: 45 (supported 43), FP rules 8, chains 1, state mature

```diff
--- exposed_services@current
+++ exposed_services@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 45 items, 45 supported, 8 FP rules, 1 chains
+> evidence: 45 items, 43 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.
@@ -57,12 +57,6 @@
 - Adversaries leverage external-facing remote services for initial access, because an internet-reachable service accepts connections from anyone who can reach it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the service is not externally reachable or refuses unauthenticated connections; then it is not an external initial access path.
   - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
-- CVE-2019-11043 is an out-of-bounds write in PHP-FPM's FastCGI path handling: NVD records that in PHP 7.1.x before 7.1.33, 7.2.x before 7.2.24, and 7.3.x before 7.3.11, certain FPM configurations allow a write past allocated buffers into FCGI protocol data, opening remote code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when the target runs a fixed PHP release, uses a non-FPM SAPI, or its FPM configuration does not expose the FCGI path described by the CVE; a banner match without the vulnerable path is only a version observation.
-  - Sources: <https://cwe.mitre.org/data/definitions/787.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11043>
-- CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
-  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384>
 - CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
@@ -220,7 +214,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **Exposed Remote Services** (class `exposed_services`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 45 curated items (45 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **Exposed Remote Services** (class `exposed_services`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 45 curated items (43 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
@@ -259,12 +253,6 @@
 - Adversaries leverage external-facing remote services for initial access, because an internet-reachable service accepts connections from anyone who can reach it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the service is not externally reachable or refuses unauthenticated connections; then it is not an external initial access path.
   - Sources: <https://attack.mitre.org/techniques/T1133/> · <https://nmap.org/docs.html>
-- CVE-2019-11043 is an out-of-bounds write in PHP-FPM's FastCGI path handling: NVD records that in PHP 7.1.x before 7.1.33, 7.2.x before 7.2.24, and 7.3.x before 7.3.11, certain FPM configurations allow a write past allocated buffers into FCGI protocol data, opening remote code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when the target runs a fixed PHP release, uses a non-FPM SAPI, or its FPM configuration does not expose the FCGI path described by the CVE; a banner match without the vulnerable path is only a version observation.
-  - Sources: <https://cwe.mitre.org/data/definitions/787.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11043>
-- CVE-2019-12384 is a polymorphic deserialization flaw in FasterXML jackson-databind before 2.9.9.1; when logback-core is on the classpath, an attacker can use the deserialized object to reach code execution.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The finding fails when jackson-databind is fixed, logback-core is absent, or the application does not deserialize attacker-controlled polymorphic data.
-  - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-12384>
 - CVE-2020-9484 is a deserialization flaw in Apache Tomcat's persistent session handling: when an attacker controls a session file and Tomcat uses a FileStore-backed PersistenceManager, a crafted request can deserialize the attacker's object and execute code.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding fails when Tomcat is outside the affected branches, uses a different session store, has a filter that rejects the attacker's object, or the attacker cannot control a file at a path known to FileStore.
   - Sources: <https://cwe.mitre.org/data/definitions/502.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-9484>
```
