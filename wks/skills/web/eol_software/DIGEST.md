<!-- GENERATED from db/wks.db — do not edit -->
# End-of-Life / Unsupported Software

> surface: `web` · CWE: CWE-1104 · OWASP: A06:2021
> maturity: **researching** — 16 items, 12 supported, 1 FP rules, 0 chains

A component no longer receives security fixes, so a known defect stays exploitable long after a patched version exists.

**Aliases:** end of life, eol software, unsupported software, outdated component, unpatched software, end of support, unmaintained third party component

## Signal

- **Detection methodology: asset inventory -> version enumeration -> EOL cross-reference -> vulnerability mapping -> exploitability assessment**  
  `high_confidence` · score 0.799 · disproved by: False positives: EOL software with mitigations (ESU, network isolation, WAF), software identified incorrectly. Must verify actual exploitability in context.
  sources: <local://cisa-kev> · <local://nvd> · <local://qualys-eol>

## Technique

- **EOL web frameworks (Django <4.2, Node.js <18, PHP <8.1, Java <17, .NET <6) contain unpatched vulnerabilities**  
  `high_confidence` · score 0.8465 · disproved by: LTS versions with active support. Backported patches by distros (Debian, RHEL). WAF rules for known exploits. Upgrading to supported version.
  sources: <local://django-supported> · <local://nodejs-releases>
- **End-of-Life operating systems (Windows 7, Server 2008, CentOS 7, Ubuntu 18.04) lack security patches and are exploitable via known vulnerabilities**  
  `high_confidence` · score 0.8465 · disproved by: Extended Security Updates (ESU) from Microsoft for paid customers. Third-party patching (0patch, mitigation scripts). Network segmentation isolating EOL systems. Compensating controls (HIPS, network IPS).
  sources: <local://endoflife-date> · <local://ms-lifecycle>
- **EOL web frameworks (Django <4.2, Node.js <18, PHP <8.1, Java <17, .NET <6) contain unpatched vulnerabilities**  
  `high_confidence` · score 0.8465 · disproved by: LTS versions with active support. Backported patches by distros (Debian, RHEL). WAF rules for known exploits. Upgrading to supported version.
  sources: <local://django-supported> · <local://nodejs-releases>
- **End-of-Life operating systems (Windows 7, Server 2008, CentOS 7, Ubuntu 18.04) lack security patches and are exploitable via known vulnerabilities**  
  `high_confidence` · score 0.8465 · disproved by: Extended Security Updates (ESU) from Microsoft for paid customers. Third-party patching (0patch, mitigation scripts). Network segmentation isolating EOL systems. Compensating controls (HIPS, network IPS).
  sources: <local://endoflife-date> · <local://ms-lifecycle>
- **EOL CMS (WordPress <6.4, Drupal <10, Joomla <4.4) are mass-exploited via known vulnerabilities**  
  `high_confidence` · score 0.819 · disproved by: Auto-updates for core (WordPress 5.6+). Security plugins (Wordfence, Sucuri). WAF rules. Regular updates. Managed hosting with patching.
  sources: <local://drupal-security> · <local://wp-security>
- **EOL third-party libraries (Log4j 1.x, Struts 2.x, Spring <5.3, Jackson <2.13, Apache Commons) introduce supply chain risk**  
  `high_confidence` · score 0.819 · disproved by: Upgrading to maintained versions. Forking and self-patching. WAF/IPS rules for known exploits. Removing unused dependencies. Software composition analysis (SCA) in CI/CD.
  sources: <local://log4shell> · <local://owasp-dep-check>
- **EOL CMS (WordPress <6.4, Drupal <10, Joomla <4.4) are mass-exploited via known vulnerabilities**  
  `high_confidence` · score 0.819 · disproved by: Auto-updates for core (WordPress 5.6+). Security plugins (Wordfence, Sucuri). WAF rules. Regular updates. Managed hosting with patching.
  sources: <local://drupal-security> · <local://wp-security>
- **EOL third-party libraries (Log4j 1.x, Struts 2.x, Spring <5.3, Jackson <2.13, Apache Commons) introduce supply chain risk**  
  `high_confidence` · score 0.819 · disproved by: Upgrading to maintained versions. Forking and self-patching. WAF/IPS rules for known exploits. Removing unused dependencies. Software composition analysis (SCA) in CI/CD.
  sources: <local://log4shell> · <local://owasp-dep-check>

## Fp Rule

- **False positive: Software is EOL but has compensating controls (ESU, network isolation, WAF, virtual patching)**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://eol-compensating> · <local://ms-esu> · <local://waf-virtual-patch>

## Chain Link

- **EOL software chains to RCE via unpatched vulnerabilities (BlueKeep, EternalBlue, Log4Shell, Drupalgeddon)**  
  `high_confidence` · score 0.835 · disproved by: Network segmentation blocks lateral spread. WAF/IPS blocks exploit traffic. ESU provides patches. Compensating controls.
  sources: <local://cisa-bluekeep> · <local://eternalblue-analysis> · <local://wormable-eol>
- **EOL libraries in build pipeline compromise software supply chain**  
  `high_confidence` · score 0.835 · disproved by: SBOM generation and monitoring. SCA blocking EOL dependencies. Dependency pinning to safe versions. Private registries with curated packages.
  sources: <local://github-dependabot> · <local://slsa-framework> · <local://supply-chain-eol>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
