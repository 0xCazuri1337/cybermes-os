# Methodology — End-of-Life / Unsupported Software

> Derived from 12 verified items. Regenerate with `python -m wks.methodgen --class eol_software --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A component no longer receives security fixes, so a known defect stays exploitable long after a patched version exists.

**References.** CWE-1104 · A06:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: asset inventory -> version enumeration -> EOL cross-reference -> vulnerability mapping -> exploitability assessment**

Systematic EOL software detection: 1) Asset discovery: network scan (nmap, masscan), cloud inventory (AWS SSM, Azure Resource Graph, GCP Asset Inventory), CMDB. 2) Version enumeration: credentialed scans (SSH, WinRM, WMI), agent-based (Qualys, Tenable, Rapid7), package manager queries. 3) EOL cross-reference: endoflife.date API, vendor APIs, local EOL database. 4) Vulnerability mapping: NVD, GitHub Advisories, vendor security bulletins for CVEs affecting EOL versions. 5) Exploitability: check for public PoC (ExploitDB, GitHub, Metasploit), assess network exposure. 6) Prioritization: internet-facing > internal, critical systems, known exploited CVEs (CISA KEV). Tools: nmap, OpenVAS, Nessus, Trivy, Grype, Syft, custom EOL database.

- *Disproof:* False positives: EOL software with mitigations (ESU, network isolation, WAF), software identified incorrectly. Must verify actual exploitability in context.
- *Evidence:* high_confidence — [cisa-kev](local://cisa-kev); [nvd](local://nvd); [qualys-eol](local://qualys-eol)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**EOL web frameworks (Django <4.2, Node.js <18, PHP <8.1, Java <17, .NET <6) contain unpatched vulnerabilities**

Framework EOL detection: 1) Identify framework via headers (X-Powered-By, Server), package files (package.json, pom.xml, composer.json, requirements.txt, csproj), error pages, fingerprinting. 2) Check version against EOL: Django 3.2 (Apr 2024), 4.1 (Dec 2023); Node.js 16 (Sep 2023), 14 (Apr 2023); PHP 8.0 (Nov 2023), 7.4 (Nov 2022); Java 11 (Sep 2023), 8 (2019/2030); .NET 5 (May 2022), 3.1 (Dec 2022); Python 3.8 (Oct 2024), 3.7 (Jun 2023). 3) Known vulns: Django CVE-2024-24680 (SQLi), Node.js prototype pollution, PHP deserialization, Java deserialization (ysoserial), .NET deserialization. 4) Exploit via public PoCs. Tools: retire.js, npm audit, pip-audit, mvn dependency:check, dotnet list package --vulnerable.

- *Disproof:* LTS versions with active support. Backported patches by distros (Debian, RHEL). WAF rules for known exploits. Upgrading to supported version.
- *Evidence:* high_confidence — [django-supported](local://django-supported); [nodejs-releases](local://nodejs-releases)

**End-of-Life operating systems (Windows 7, Server 2008, CentOS 7, Ubuntu 18.04) lack security patches and are exploitable via known vulnerabilities**

EOL OS detection and exploitation: 1) Identify OS version via banner grabbing (SSH, RDP, SMB, HTTP Server header), nmap -O, or credentialed scans. 2) Cross-reference with EOL databases (endoflife.date, vendor announcements). 3) EOL OS list: Windows 7/8.1 (Jan 2023), Server 2008/2008 R2 (Jan 2020), CentOS 7 (Jun 2024), Ubuntu 18.04 (Apr 2023), Debian 9 (Jun 2022), RHEL 6/7 (2020/2024). 4) Exploit known unpatched CVEs: BlueKeep (CVE-2019-0708), EternalBlue (MS17-010), SMBGhost (CVE-2020-0796), PrintNightmare (CVE-2021-34527). 5) No vendor patches = permanent vulnerability. Tools: nmap, nessus, openvas, wmiexec for version enumeration.

- *Disproof:* Extended Security Updates (ESU) from Microsoft for paid customers. Third-party patching (0patch, mitigation scripts). Network segmentation isolating EOL systems. Compensating controls (HIPS, network IPS).
- *Evidence:* high_confidence — [endoflife-date](local://endoflife-date); [ms-lifecycle](local://ms-lifecycle)

**EOL web frameworks (Django <4.2, Node.js <18, PHP <8.1, Java <17, .NET <6) contain unpatched vulnerabilities**

Framework EOL detection: 1) Identify framework via headers (X-Powered-By, Server), package files (package.json, pom.xml, composer.json, requirements.txt, csproj), error pages, fingerprinting. 2) Check version against EOL: Django 3.2 (Apr 2024), 4.1 (Dec 2023); Node.js 16 (Sep 2023), 14 (Apr 2023); PHP 8.0 (Nov 2023), 7.4 (Nov 2022); Java 11 (Sep 2023), 8 (2019/2030); .NET 5 (May 2022), 3.1 (Dec 2022); Python 3.8 (Oct 2024), 3.7 (Jun 2023). 3) Known vulns: Django CVE-2024-24680 (SQLi), Node.js prototype pollution, PHP deserialization, Java deserialization (ysoserial), .NET deserialization. 4) Exploit via public PoCs. Tools: retire.js, npm audit, pip-audit, mvn dependency:check, dotnet list package --vulnerable.

- *Disproof:* LTS versions with active support. Backported patches by distros (Debian, RHEL). WAF rules for known exploits. Upgrading to supported version.
- *Evidence:* high_confidence — [django-supported](local://django-supported); [nodejs-releases](local://nodejs-releases)

**End-of-Life operating systems (Windows 7, Server 2008, CentOS 7, Ubuntu 18.04) lack security patches and are exploitable via known vulnerabilities**

EOL OS detection and exploitation: 1) Identify OS version via banner grabbing (SSH, RDP, SMB, HTTP Server header), nmap -O, or credentialed scans. 2) Cross-reference with EOL databases (endoflife.date, vendor announcements). 3) EOL OS list: Windows 7/8.1 (Jan 2023), Server 2008/2008 R2 (Jan 2020), CentOS 7 (Jun 2024), Ubuntu 18.04 (Apr 2023), Debian 9 (Jun 2022), RHEL 6/7 (2020/2024). 4) Exploit known unpatched CVEs: BlueKeep (CVE-2019-0708), EternalBlue (MS17-010), SMBGhost (CVE-2020-0796), PrintNightmare (CVE-2021-34527). 5) No vendor patches = permanent vulnerability. Tools: nmap, nessus, openvas, wmiexec for version enumeration.

- *Disproof:* Extended Security Updates (ESU) from Microsoft for paid customers. Third-party patching (0patch, mitigation scripts). Network segmentation isolating EOL systems. Compensating controls (HIPS, network IPS).
- *Evidence:* high_confidence — [endoflife-date](local://endoflife-date); [ms-lifecycle](local://ms-lifecycle)

**EOL CMS (WordPress <6.4, Drupal <10, Joomla <4.4) are mass-exploited via known vulnerabilities**

CMS EOL detection and exploitation: 1) Identify CMS via meta generator, readme.html, wp-includes/version.php, CHANGELOG.txt, admin login paths. 2) Version enumeration: WordPress readme.html, wp-includes/version.php; Drupal CHANGELOG.txt, /core/lib/Drupal.php; Joomla administrator/manifests/files/joomla.xml. 3) EOL versions: WordPress <6.4 (no security support), Drupal 9 (Nov 2023), Joomla 3.x (Aug 2023). 4) Mass exploitation: WPScan, droopescan, joomscan for vuln detection. Known vulns: WP File Manager RCE, Drupalgeddon2/3, Joomla com_fields SQLi. 5) Plugin/theme EOL: abandoned plugins with known vulns. Tools: WPScan, droopescan, joomscan, CMSeeK.

- *Disproof:* Auto-updates for core (WordPress 5.6+). Security plugins (Wordfence, Sucuri). WAF rules. Regular updates. Managed hosting with patching.
- *Evidence:* high_confidence — [drupal-security](local://drupal-security); [wp-security](local://wp-security)

**EOL third-party libraries (Log4j 1.x, Struts 2.x, Spring <5.3, Jackson <2.13, Apache Commons) introduce supply chain risk**

Library EOL detection: 1) SBOM generation (Syft, CycloneDX) or dependency tree (npm ls, mvn dependency:tree, pip list, dotnet list package). 2) Cross-reference with OSS Index, GitHub Advisory Database, NVD for EOL status. 3) Critical EOL libraries: Log4j 1.x (EOL 2015, CVE-2021-44228 Log4Shell in 2.x), Struts 2.x (frequent RCE), Spring Framework <5.3 (EOL), Jackson <2.13 (deserialization), Apache Commons Collections (ysoserial gadgets). 4) Exploit: public PoCs for known CVEs. 5) Transitive dependencies: EOL library pulled indirectly. Tools: OWASP Dependency Check, Snyk, GitHub Dependabot, Trivy, Grype.

- *Disproof:* Upgrading to maintained versions. Forking and self-patching. WAF/IPS rules for known exploits. Removing unused dependencies. Software composition analysis (SCA) in CI/CD.
- *Evidence:* high_confidence — [log4shell](local://log4shell); [owasp-dep-check](local://owasp-dep-check)

**EOL CMS (WordPress <6.4, Drupal <10, Joomla <4.4) are mass-exploited via known vulnerabilities**

CMS EOL detection and exploitation: 1) Identify CMS via meta generator, readme.html, wp-includes/version.php, CHANGELOG.txt, admin login paths. 2) Version enumeration: WordPress readme.html, wp-includes/version.php; Drupal CHANGELOG.txt, /core/lib/Drupal.php; Joomla administrator/manifests/files/joomla.xml. 3) EOL versions: WordPress <6.4 (no security support), Drupal 9 (Nov 2023), Joomla 3.x (Aug 2023). 4) Mass exploitation: WPScan, droopescan, joomscan for vuln detection. Known vulns: WP File Manager RCE, Drupalgeddon2/3, Joomla com_fields SQLi. 5) Plugin/theme EOL: abandoned plugins with known vulns. Tools: WPScan, droopescan, joomscan, CMSeeK.

- *Disproof:* Auto-updates for core (WordPress 5.6+). Security plugins (Wordfence, Sucuri). WAF rules. Regular updates. Managed hosting with patching.
- *Evidence:* high_confidence — [drupal-security](local://drupal-security); [wp-security](local://wp-security)

**EOL third-party libraries (Log4j 1.x, Struts 2.x, Spring <5.3, Jackson <2.13, Apache Commons) introduce supply chain risk**

Library EOL detection: 1) SBOM generation (Syft, CycloneDX) or dependency tree (npm ls, mvn dependency:tree, pip list, dotnet list package). 2) Cross-reference with OSS Index, GitHub Advisory Database, NVD for EOL status. 3) Critical EOL libraries: Log4j 1.x (EOL 2015, CVE-2021-44228 Log4Shell in 2.x), Struts 2.x (frequent RCE), Spring Framework <5.3 (EOL), Jackson <2.13 (deserialization), Apache Commons Collections (ysoserial gadgets). 4) Exploit: public PoCs for known CVEs. 5) Transitive dependencies: EOL library pulled indirectly. Tools: OWASP Dependency Check, Snyk, GitHub Dependabot, Trivy, Grype.

- *Disproof:* Upgrading to maintained versions. Forking and self-patching. WAF/IPS rules for known exploits. Removing unused dependencies. Software composition analysis (SCA) in CI/CD.
- *Evidence:* high_confidence — [log4shell](local://log4shell); [owasp-dep-check](local://owasp-dep-check)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: Software is EOL but has compensating controls (ESU, network isolation, WAF, virtual patching)**

EOL software with mitigations may not be immediately exploitable: 1) Microsoft ESU (Extended Security Updates) - paid patches for Windows 7/Server 2008. 2) Network isolation - air-gapped, segmented VLAN, no internet access. 3) Virtual patching - WAF/IPS rules blocking exploit traffic. 4) Host-based protection - HIPS, application whitelisting. 5) Compensating controls documented in risk register. Verification: check for ESU enrollment, network architecture, WAF rules, HIPS policies. If compensating controls effective and monitored, risk reduced but not eliminated.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [eol-compensating](local://eol-compensating); [ms-esu](local://ms-esu); [waf-virtual-patch](local://waf-virtual-patch)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**EOL software chains to RCE via unpatched vulnerabilities (BlueKeep, EternalBlue, Log4Shell, Drupalgeddon)**

EOL -> RCE chain: 1) Identify EOL component (OS, framework, CMS, library). 2) Find unpatched CVE with public RCE PoC. 3) Exploit: BlueKeep (RDP), EternalBlue (SMB), Log4Shell (JNDI), Drupalgeddon (PHP), Struts RCE (OGNL). 4) Initial access -> post-exploitation. Impact: Single EOL component = full system compromise. Wormable: BlueKeep, EternalBlue, Log4Shell spread automatically.

- *Disproof:* Network segmentation blocks lateral spread. WAF/IPS blocks exploit traffic. ESU provides patches. Compensating controls.
- *Evidence:* high_confidence — [cisa-bluekeep](local://cisa-bluekeep); [eternalblue-analysis](local://eternalblue-analysis); [wormable-eol](local://wormable-eol)

**EOL libraries in build pipeline compromise software supply chain**

EOL library -> supply chain compromise: 1) EOL library in application dependencies (transitive). 2) Library has unpatched vulnerability (deserialization, RCE). 3) Attacker exploits via application input reaching library. 4) Or: build system uses EOL tool (Maven, Gradle, npm) with vuln. 5) Compromised artifact published. 6) Downstream consumers affected. SLSA/SBOM helps detect. Tools: SCA in CI/CD, signed provenance, dependency pinning.

- *Disproof:* SBOM generation and monitoring. SCA blocking EOL dependencies. Dependency pinning to safe versions. Private registries with curated packages.
- *Evidence:* high_confidence — [github-dependabot](local://github-dependabot); [slsa-framework](local://slsa-framework); [supply-chain-eol](local://supply-chain-eol)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
