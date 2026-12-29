<!-- GENERATED from db/wks.db — do not edit -->
# Remote Monitoring and Management Abuse

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 20 items, 20 supported, 0 FP rules, 0 chains

RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.

**Aliases:** rmm, remote monitoring, teamviewer, anydesk, screenconnect, remote management tool, vnc

## Technique

- **Kaseya VSA on-premise servers are targeted for supply chain attacks via SQL injection (CVE-2021-30116) and authentication bypass, enabling mass ransomware deployment**  
  `high_confidence` · score 0.945 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attack.mitre.org/techniques/T1195/002/> · <https://helpdesk.kaseya.com/hc/en-us/articles/4409789531281> · <https://nvd.nist.gov/vuln/detail/CVE-2021-30116> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-188a> · <local://cisa-kev-cve-2021-30116> · <local://cve-2021-30116-kaseya> · <local://kaseya-security-advisory> · <local://mitre-t1195-002> · <local://revil-kaseya-supply-chain>
- **MeshCentral self-hosted instances exposed to internet with default credentials allow full device management and remote shell access**  
  `high_confidence` · score 0.945 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://github.com/Ylianst/MeshCentral/blob/master/docs/security.md> · <https://github.com/Ylianst/MeshCentral/wiki/Hardening> · <https://nvd.nist.gov/vuln/detail/CVE-2022-2312> · <https://www.shodan.io/search?query=MeshCentral> · <local://cve-2022-2312-meshcentral> · <local://meshcentral-hardening> · <local://meshcentral-security-docs> · <local://mitre-t1219> · <local://shodan-meshcentral>
- **ConnectWise ScreenConnect CVE-2024-1709: Authentication bypass via path traversal in setup wizard leading to RCE**  
  `high_confidence` · score 0.9175 · disproved by: ScreenConnect updated to 23.9.8+, /Setup access restricted, WAF rules for path traversal deployed
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attackerkb.com/topics/6VvZsX8qR6/cve-2024-1709> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml> · <https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory> · <https://www.huntress.com/blog/cve-2024-1709-connectwise-screenconnect-authentication-bypass>
- **ConnectWise ScreenConnect (formerly ConnectWise Control) servers exposed to the internet are actively targeted for initial access via CVE-2024-1709 and authentication bypasses**  
  `high_confidence` · score 0.9175 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attack.mitre.org/techniques/T1219/003/> · <https://nvd.nist.gov/vuln/detail/CVE-2024-1709> · <https://www.connectwise.com/company/trust/security-advisories> · <https://www.huntress.com/blog/cve-2024-1709-connectwise-screenconnect-exploitation> · <local://cisa-kev-cve-2024-1709> · <local://connectwise-security-advisory> · <local://cve-2024-1709-screenconnect> · <local://huntress-screenconnect-campaign> · <local://mitre-t1219-003>
- **N-able N-central CVE-2023-45767: SQL injection in web console leading to authentication bypass and RCE**  
  `high_confidence` · score 0.9175 · disproved by: N-central updated to 2023.3+, WAF rules for SQLi deployed, MFA on admin console enforced
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-45767.yaml> · <https://www.horizon3.ai/n-able-n-central-sql-injection-cve-2023-45767/> · <https://www.n-able.com/resources/security-advisory-cve-2023-45767> · <https://www.tenable.com/cve/CVE-2023-45767>
- **Remote Utilities Host (RU Host) agents exposed with default 'Admin' account and no password allow full remote control and file transfer**  
  `high_confidence` · score 0.9175 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.remoteutilities.com/support/docs/ports/> · <https://www.remoteutilities.com/support/docs/security/> · <https://www.shodan.io/search?query=Remote+Utilities> · <local://cisa-rmm-advisory> · <local://mitre-t1219> · <local://remoteutilities-ports> · <local://remoteutilities-security-guide> · <local://shodan-remoteutilities>
- **SolarWinds RMM CVE-2024-28995: Authentication bypass in web portal leading to credential theft and lateral movement**  
  `high_confidence` · score 0.9175 · disproved by: SolarWinds RMM updated, MFA enforced, login anomalies monitored
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-28995.yaml> · <https://www.bleepingcomputer.com/news/security/solarwinds-rmm-flaw-lets-attackers-bypass-mfa-steal-credentials/> · <https://www.horizon3.ai/solarwinds-rmm-authentication-bypass-cve-2024-28995/> · <https://www.solarwinds.com/trust-center/security-advisories/cve-2024-28995>
- **TeamViewer instances exposed to the internet with weak or default passwords allow unauthenticated remote access and full system control**  
  `high_confidence` · score 0.9175 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://community.teamviewer.com/t5/Knowledge-Base/Security-Best-Practices/ta-p/5265> · <https://nvd.nist.gov/vuln/detail/CVE-2020-13699> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-243a> · <https://www.shodan.io/search?query=TeamViewer> · <local://cisa-alert-aa21-243a> · <local://cve-2020-13699-teamviewer> · <local://mitre-t1219> · <local://shodan-teamviewer> · <local://teamviewer-security-best-practices>
- **Generic RMM Agent Hijack: Compromise RMM agent communication to deploy payloads to managed fleet**  
  `high_confidence` · score 0.89 · disproved by: Certificate pinning enforced, agent integrity verification active, MFA on management console, network segmentation
  sources: <https://attack.mitre.org/techniques/T1546/008/> · <https://github.com/attckr/rmm-protocol-analysis> · <https://www.cisa.gov/sites/default/files/publications/cri_rmm_security_guide_508c.pdf> · <https://www.crowdstrike.com/blog/rmm-software-supply-chain-attacks/> · <https://www.huntress.com/blog/rmm-compromise-what-you-need-to-know>
- **Kaseya VSA CVE-2021-30116: Authentication bypass in VSA web interface leading to supply chain ransomware**  
  `high_confidence` · score 0.89 · disproved by: VSA patched, admin interface restricted, agent deployments monitored
  sources: <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2021/CVE-2021-30116.yaml> · <https://www.cisa.gov/news-events/alerts/2021/07/03/cisa-releases-guidance-kaseya-vsa-supply-chain-ransomware-attack> · <https://www.kaseya.com/resources/kaseya-vsa-security-advisory/> · <https://www.mandiant.com/resources/blog/kaseya-vsa-ransomware-supply-chain> · <https://www.ncsc.nl/actueel/kwetsbaarheid-in-kaseya-vsa-geactiveerd-voor-ransomware-aanvallen>
- **Pulseway RMM CVE-2022-30152: RCE via insecure deserialization in web API endpoint**  
  `high_confidence` · score 0.89 · disproved by: Pulseway updated, unused API endpoints disabled, WAF rules for deserialization deployed
  sources: <https://codewhitesec.blogspot.com/2022/06/pulseway-rmm-rce-cve-2022-30152.html> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-30152> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-30152.yaml> · <https://github.com/pwntester/ysoserial.net> · <https://www.pulseway.com/security-advisory>
- **Action1 RMM cloud instances with default credentials and weak MFA enrollment allow unauthorized access to managed endpoints**  
  `high_confidence` · score 0.8815 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://developer.action1.com/docs/api-security> · <https://www.action1.com/security/> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.reddit.com/r/msp/comments/action1_compromise/> · <local://action1-api-security> · <local://action1-compromise-reports> · <local://action1-security-docs> · <local://cisa-rmm-advisory> · <local://mitre-t1219>
- **Datto RMM CVE-2022-2313: Authentication bypass via weak JWT validation allowing full platform compromise**  
  `high_confidence` · score 0.8625 · disproved by: JWT secrets rotated and strengthened, Datto RMM updated
  sources: <https://bishopfox.com/blog/datto-rmm-authentication-bypass> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-2313> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-2313.yaml> · <https://github.com/ticarpi/jwt_tool> · <https://www.datto.com/resources/security-advisories>
- **N-able N-central (formerly SolarWinds MSP) servers exposed to internet are targeted for CVE-2020-10148 (RCE) and credential harvesting via exposed APIs**  
  `high_confidence` · score 0.8625 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1195/002/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-10148> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-008a> · <https://www.n-able.com/company/trust-center/security-advisories> · <local://cisa-msp-supply-chain> · <local://cve-2020-10148-ncentral> · <local://mitre-t1195-002> · <local://nable-security-advisory> · <local://solarwinds-lessons>
- **Action1 RMM CVE-2023-47218: SSRF in web console leading to cloud metadata access and lateral movement**  
  `high_confidence` · score 0.854 · disproved by: Internal metadata access blocked, webhook URLs validated, Action1 updated
  sources: <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-47218> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-47218.yaml> · <https://github.com/swisskyrepo/SSRFmap> · <https://www.action1.com/security-advisory/> · <https://www.assetnote.io/resources/research/action1-rmm-ssrf-cve-2023-47218>
- **Datto RMM agents with exposed web interfaces allow credential theft via CVE-2022-2313 and weak default configurations, leading to MSP compromise**  
  `high_confidence` · score 0.854 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/004/> · <https://nvd.nist.gov/vuln/detail/CVE-2022-2313> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.datto.com/resources/security-bulletins> · <https://www.huntress.com/blog/datto-rmm-security> · <local://cisa-rmm-advisory> · <local://cve-2022-2313-datto> · <local://datto-security-bulletin> · <local://huntress-datto-analysis> · <local://mitre-t1219-004>
- **RustDesk self-hosted servers (hbbs/hbbr) exposed with default configurations allow unauthorized remote access and ID enumeration**  
  `high_confidence` · score 0.854 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://github.com/rustdesk/rustdesk/issues?q=security> · <https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/> · <https://rustdesk.com/docs/en/self-host/security/> · <https://www.shodan.io/search?query=RustDesk> · <local://mitre-t1219> · <local://rustdesk-github-security> · <local://rustdesk-hardening> · <local://rustdesk-security-docs> · <local://shodan-rustdesk>
- **Splashtop Streamer agents with weak or default passwords allow unauthenticated remote desktop access and file transfer**  
  `high_confidence` · score 0.854 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://nvd.nist.gov/vuln/detail/CVE-2019-17633> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-243a> · <https://www.shodan.io/search?query=Splashtop> · <https://www.splashtop.com/security> · <local://cisa-remote-access-advisory> · <local://cve-2019-17633-splashtop> · <local://mitre-t1219> · <local://shodan-splashtop> · <local://splashtop-security-guide>
- **Ameyo Contact Center CVE-2023-37576: RCE via deserialization in RMM component exposed on management port**  
  `high_confidence` · score 0.8265 · disproved by: RMI disabled if unused, Ameyo updated, network segmentation enforced
  sources: <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-37576> · <https://github.com/frohoff/ysoserial> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-37576.yaml> · <https://www.ameyo.com/security-advisory> · <https://www.synacktiv.com/en/publications/ameyo-contact-center-rce-cve-2023-37576>
- **AnyDesk unattended access feature with static passwords allows persistent remote access if credentials are compromised or brute-forced**  
  `high_confidence` · score 0.799 · disproved by: RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
  sources: <https://anydesk.com/en/security> · <https://attack.mitre.org/techniques/T1219/002/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-13160> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.reddit.com/r/sysadmin/comments/anydesk_brute_force/> · <local://anydesk-brute-force-reports> · <local://anydesk-security-guide> · <local://cisa-rmm-advisory> · <local://cve-2020-13160-anydesk> · <local://mitre-t1219-002>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
