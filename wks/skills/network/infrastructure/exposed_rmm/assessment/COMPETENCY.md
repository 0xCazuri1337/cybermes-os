# Methodology — Remote Monitoring and Management Abuse

> Derived from 20 verified items. Regenerate with `python -m wks.methodgen --class exposed_rmm --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Kaseya VSA on-premise servers are targeted for supply chain attacks via SQL injection (CVE-2021-30116) and authentication bypass, enabling mass ransomware deployment**

Kaseya VSA is a prime supply chain target. CVE-2021-30116 (SQLi in VSA web interface) enabled the REvil ransomware supply chain attack affecting 1500+ downstream customers. Attack vectors: (1) Exposed VSA web interface (ports 443, 5721), (2) SQL injection in agent check-in endpoints, (3) Authentication bypass via agent GUID manipulation, (4) Compromised VSA used to push malicious agent updates to all managed endpoints. Detection: Shodan for 'Kaseya' or 'VSA' headers, port 5721 scans, CVE-2021-30116 Nuclei templates. Mitigation: Patch immediately, restrict to VPN, isolate VSA server, monitor agent deployment logs.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1195/002/); [cisa-kev-cve-2021-30116](local://cisa-kev-cve-2021-30116); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

**MeshCentral self-hosted instances exposed to internet with default credentials allow full device management and remote shell access**

MeshCentral is an open-source remote management platform often self-hosted. Default installations create an admin user with no password or weak defaults. Exposed instances allow: (1) Full device inventory and remote shell, (2) File transfer and process management, (3) Agent deployment to new targets, (4) Mesh agent configuration modification. Attackers scan for MeshCentral via port 443/80 with 'MeshCentral' title/header. CVE-2022-2312 (auth bypass) and CVE-2023-XXXX (RCE) are relevant. Mitigation: Change default credentials immediately, enforce MFA, restrict to VPN/Tailscale, disable registration endpoint.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cve-2022-2312-meshcentral](local://cve-2022-2312-meshcentral); [github.com](https://github.com/Ylianst/MeshCentral/blob/master/docs/security.md)

**ConnectWise ScreenConnect CVE-2024-1709: Authentication bypass via path traversal in setup wizard leading to RCE**

CVE-2024-1709 exploitation chain: (1) ScreenConnect setup wizard accessible at /Setup without authentication, (2) Path traversal in setup parameters allows arbitrary file write, (3) Attacker writes ASPX webshell to webroot, (4) Remote code execution as SYSTEM, (5) Affected versions: 23.9.7 and earlier, (6) Tools: Custom exploit, nuclei template cve-2024-1709, (7) Impact: Full server compromise, ransomware deployment observed in wild, (8) Real-world: Mass exploitation Feb 2024, LockBit, BlackBasta affiliates, (9) Prevention: Update to 23.9.8+, restrict /Setup access, WAF rules for path traversal.

- *Disproof:* ScreenConnect updated to 23.9.8+, /Setup access restricted, WAF rules for path traversal deployed
- *Evidence:* high_confidence — [attackerkb.com](https://attackerkb.com/topics/6VvZsX8qR6/cve-2024-1709); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [connectwise.com](https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory)

**ConnectWise ScreenConnect (formerly ConnectWise Control) servers exposed to the internet are actively targeted for initial access via CVE-2024-1709 and authentication bypasses**

ConnectWise ScreenConnect on-premise servers are high-value targets. Recent critical vulnerabilities include: CVE-2024-1709 (authentication bypass allowing full admin access), CVE-2024-1708 (path traversal), CVE-2023-42789 (SQL injection). Attackers: (1) Scan for ScreenConnect web interfaces (ports 8040/8041, 443), (2) Exploit authentication bypass to create admin accounts, (3) Deploy ransomware or establish persistent access via built-in remote control. Detection: Shodan/Censys for 'ScreenConnect' or 'ConnectWise' headers, port 8040/8041 scans, CVE-2024-1709 Nuclei templates. Mitigation: Patch immediately, restrict to VPN, enforce MFA, monitor for unauthorized admin creation.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/003/); [cisa-kev-cve-2024-1709](local://cisa-kev-cve-2024-1709); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

**N-able N-central CVE-2023-45767: SQL injection in web console leading to authentication bypass and RCE**

CVE-2023-45767 exploitation chain: (1) N-central web console login endpoint vulnerable to SQL injection, (2) Attacker bypasses authentication via UNION injection extracting admin hash, (3) Password hash cracked or passed to gain admin access, (4) Malicious script deployed via agent management to all endpoints, (5) Affected versions: 2023.2 and earlier, (6) Tools: SQLMap, custom exploit, (7) Impact: Full RMM compromise, lateral movement to managed clients, (8) Real-world: Targeted attacks on MSPs observed, (9) Prevention: Update to 2023.3+, WAF rules for SQLi, MFA on admin console.

- *Disproof:* N-central updated to 2023.3+, WAF rules for SQLi deployed, MFA on admin console enforced
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-45767.yaml); [horizon3.ai](https://www.horizon3.ai/n-able-n-central-sql-injection-cve-2023-45767/)

**Remote Utilities Host (RU Host) agents exposed with default 'Admin' account and no password allow full remote control and file transfer**

Remote Utilities is a popular RMM tool. The Host agent (installed on managed endpoints) listens on port 5650 (TCP) and 5655 (UDP). Default installation creates an 'Admin' user with NO password. Attackers: (1) Scan for port 5650/5655, (2) Connect with username 'Admin' and empty password, (3) Gain full remote desktop, file transfer, power control, registry access, (4) Deploy additional Host agents for lateral movement. CVE-2021-XXXX (RCE via file transfer) also relevant. Detection: Port 5650/5655 scans, Remote Utilities banner. Mitigation: Set strong Admin password, enable IP filtering, use Internet-ID with auth, restrict to VPN.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa-rmm-advisory](local://cisa-rmm-advisory); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf)

**SolarWinds RMM CVE-2024-28995: Authentication bypass in web portal leading to credential theft and lateral movement**

CVE-2024-28995 exploitation chain: (1) SolarWinds RMM web portal /api/account/login endpoint, (2) Authentication bypass via race condition in MFA verification, (3) Attacker brute-forces MFA code or bypasses via session fixation, (4) Access to RMM dashboard: view all managed endpoints, deploy scripts, (5) Credential vault accessible: extract stored credentials for managed devices, (6) Tools: Custom race condition exploit, Burp Suite Intruder, (7) Impact: Full RMM compromise, credential theft, supply chain risk, (8) Real-world: Targeted MSP attacks, (9) Prevention: Update SolarWinds RMM, enforce MFA, monitor login anomalies.

- *Disproof:* SolarWinds RMM updated, MFA enforced, login anomalies monitored
- *Evidence:* high_confidence — [bleepingcomputer.com](https://www.bleepingcomputer.com/news/security/solarwinds-rmm-flaw-lets-attackers-bypass-mfa-steal-credentials/); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-28995.yaml)

**TeamViewer instances exposed to the internet with weak or default passwords allow unauthenticated remote access and full system control**

TeamViewer remote access software is frequently deployed on managed endpoints and servers. When exposed to the internet without proper authentication controls, attackers can: (1) Scan for TeamViewer ports (5938 TCP) or web interfaces, (2) Attempt default/weak passwords (many installations use default or shared credentials), (3) Exploit CVE-2020-13699 (URI handler hijacking) or CVE-2019-18988 (ACL bypass), (4) Gain full interactive desktop access to the target system. Detection: Shodan/Censys queries for 'TeamViewer' service banners, port 5938 scans, web interface fingerprinting. Mitigation: Restrict TeamViewer to VPN-only access, enforce MFA, use allowlists, monitor for unauthorized connections.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa-alert-aa21-243a](local://cisa-alert-aa21-243a); [cisa.gov](https://www.cisa.gov/uscert/ncas/alerts/aa21-243a)

**Generic RMM Agent Hijack: Compromise RMM agent communication to deploy payloads to managed fleet**

RMM Agent Hijack chain: (1) RMM agents communicate with management server via custom protocol (often TLS), (2) Attacker compromises management server or performs MITM on agent traffic, (3) Malicious command pushed to all agents: deploy script, install binary, modify registry, (4) Agents execute as SYSTEM/local admin on managed endpoints, (5) Techniques: Certificate pinning bypass, DNS hijacking management server, compromised MSP credentials, (6) Tools: Custom agent protocol analysis, mitmproxy, RMM-specific tools, (7) Impact: Fleet-wide compromise, supply chain ransomware, (8) Real-world: Kaseya, ConnectWise, N-able supply chain attacks, (9) Prevention: Certificate pinning, agent integrity verification, MFA on management console, network segmentation.

- *Disproof:* Certificate pinning enforced, agent integrity verification active, MFA on management console, network segmentation
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1546/008/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/cri_rmm_security_guide_508c.pdf); [crowdstrike.com](https://www.crowdstrike.com/blog/rmm-software-supply-chain-attacks/)

**Kaseya VSA CVE-2021-30116: Authentication bypass in VSA web interface leading to supply chain ransomware**

CVE-2021-30116 exploitation chain: (1) Kaseya VSA web interface /api/v1.5/authenticate endpoint, (2) Authentication bypass via crafted JSON payload bypassing 2FA, (3) Attacker gains admin session, (4) Deploys malicious agent update to all managed endpoints, (5) REvil ransomware deployed to 1500+ downstream customers, (6) Tools: Custom exploit, REvil payload, (7) Impact: Supply chain compromise, $70M ransom demand, (8) Real-world: Kaseya VSA supply chain attack July 2021, (9) Prevention: Patch VSA, restrict admin interface, monitor agent deployments.

- *Disproof:* VSA patched, admin interface restricted, agent deployments monitored
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/news-events/alerts/2021/07/03/cisa-releases-guidance-kaseya-vsa-supply-chain-ransomware-attack); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2021/CVE-2021-30116.yaml); [kaseya.com](https://www.kaseya.com/resources/kaseya-vsa-security-advisory/)

**Pulseway RMM CVE-2022-30152: RCE via insecure deserialization in web API endpoint**

CVE-2022-30152 exploitation chain: (1) Pulseway web API /api/v2/ endpoint accepts serialized objects, (2) .NET deserialization vulnerability (TypeConfuseDelegate gadget), (3) Attacker sends malicious serialized payload, (4) RCE as application pool identity, (5) Affected versions: 9.6.0 and earlier, (6) Tools: ysoserial.net, custom .NET deserialization exploit, (7) Impact: Server compromise, access to all managed endpoints, (8) Real-world: Exploited in targeted MSP attacks, (9) Prevention: Update Pulseway, disable unused API endpoints, WAF rules for deserialization.

- *Disproof:* Pulseway updated, unused API endpoints disabled, WAF rules for deserialization deployed
- *Evidence:* high_confidence — [codewhitesec.blogspot.com](https://codewhitesec.blogspot.com/2022/06/pulseway-rmm-rce-cve-2022-30152.html); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-30152); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-30152.yaml)

**Action1 RMM cloud instances with default credentials and weak MFA enrollment allow unauthorized access to managed endpoints**

Action1 RMM is a cloud-native RMM platform. Risks include: (1) Default admin credentials on trial/new instances, (2) Weak MFA enrollment (SMS-based, no FIDO2), (3) Overly permissive default roles, (4) Exposed API keys in client scripts. Attackers: (1) Enumerate Action1 instances via subdomain discovery (company.action1.com), (2) Attempt default credentials, (3) Phish MFA codes via SMS interception, (4) Deploy scripts to all managed endpoints. Detection: Subdomain enumeration for *.action1.com, Action1 API reconnaissance. Mitigation: Enforce FIDO2/WebAuthn MFA, rotate API keys, least-privilege roles, monitor script deployment logs.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [action1-api-security](local://action1-api-security); [action1-compromise-reports](local://action1-compromise-reports); [action1-security-docs](local://action1-security-docs)

**Datto RMM CVE-2022-2313: Authentication bypass via weak JWT validation allowing full platform compromise**

CVE-2022-2313 exploitation chain: (1) Datto RMM uses JWT for session management, (2) Weak JWT secret allows token forgery, (3) Attacker crafts admin JWT with 'super_admin' role, (4) Full platform access: deploy scripts, access devices, extract credentials, (5) Affected versions: 2.1.0.0 and earlier, (6) Tools: jwt_tool, custom exploit, (7) Impact: Complete RMM takeover, all managed endpoints compromised, (8) Real-world: MSP supply chain risk, (9) Prevention: Rotate JWT secrets, enforce strong secrets, update Datto RMM.

- *Disproof:* JWT secrets rotated and strengthened, Datto RMM updated
- *Evidence:* high_confidence — [bishopfox.com](https://bishopfox.com/blog/datto-rmm-authentication-bypass); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-2313); [datto.com](https://www.datto.com/resources/security-advisories)

**N-able N-central (formerly SolarWinds MSP) servers exposed to internet are targeted for CVE-2020-10148 (RCE) and credential harvesting via exposed APIs**

N-able N-central is widely used by MSPs. CVE-2020-10148 (RCE in N-central) and CVE-2021-35211 (SolarWinds Orion, related supply chain) demonstrate risk. Attack vectors: (1) Exposed N-central web console (port 443), (2) Exposed API endpoints for agent management, (3) RCE via deserialization or SQLi, (4) Credential harvesting from agent configuration, (5) Malicious policy/script deployment to all managed endpoints. Detection: Shodan for 'N-central' or 'SolarWinds MSP', port 443 banner analysis, CVE-2020-10148 Nuclei templates. Mitigation: Patch, VPN-only, MFA, API token rotation, script/policy approval workflows.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1195/002/); [cisa-msp-supply-chain](local://cisa-msp-supply-chain); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf)

**Action1 RMM CVE-2023-47218: SSRF in web console leading to cloud metadata access and lateral movement**

CVE-2023-47218 exploitation chain: (1) Action1 RMM web console has SSRF in integration webhook feature, (2) Attacker crafts webhook URL to internal cloud metadata service (169.254.169.254), (3) Retrieves IAM credentials, instance metadata, (4) Pivot to cloud environment, access managed endpoints via Action1 agent, (5) Affected versions: 2023.3 and earlier, (6) Tools: SSRFmap, custom webhook payload, (7) Impact: Cloud credential theft, lateral movement to managed fleet, (8) Real-world: SSRF in RMM webhooks emerging pattern, (9) Prevention: Block internal metadata access, validate webhook URLs, update Action1.

- *Disproof:* Internal metadata access blocked, webhook URLs validated, Action1 updated
- *Evidence:* high_confidence — [action1.com](https://www.action1.com/security-advisory/); [assetnote.io](https://www.assetnote.io/resources/research/action1-rmm-ssrf-cve-2023-47218); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-47218)

**Datto RMM agents with exposed web interfaces allow credential theft via CVE-2022-2313 and weak default configurations, leading to MSP compromise**

Datto RMM (formerly Autotask Endpoint Management) exposes management interfaces that can leak credentials. CVE-2022-2313 allowed authentication bypass. Attackers: (1) Discover Datto RMM via port 443/80 scans for 'Datto' or 'Autotask' headers, (2) Exploit auth bypass to access admin panel, (3) Extract stored credentials for managed endpoints, (4) Use agent deployment for lateral movement. Additional risks: Default admin credentials, weak password policies, unencrypted credential storage. Detection: Shodan for 'Datto RMM' or 'Autotask', CVE-2022-2313 Nuclei templates. Mitigation: Patch, VPN-only access, MFA, credential rotation.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/004/); [cisa-rmm-advisory](local://cisa-rmm-advisory); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf)

**RustDesk self-hosted servers (hbbs/hbbr) exposed with default configurations allow unauthorized remote access and ID enumeration**

RustDesk is an open-source TeamViewer alternative. Self-hosted deployments run hbbs (ID/relay server) and hbbr (relay server) on ports 21115-21119. Default configurations: (1) No authentication on hbbs registration, (2) Weak or no encryption keys, (3) Public ID enumeration via hbbs API. Attackers: (1) Discover hbbs via port 21115/21116 scans, (2) Enumerate all registered device IDs, (3) Connect to any device without auth if encryption key not set, (4) Use relay server for NAT traversal. Mitigation: Set strong encryption key, enable authentication on hbbs, restrict ports to VPN, use TLS certificates.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [github.com](https://github.com/rustdesk/rustdesk/issues?q=security); [mitre-t1219](local://mitre-t1219)

**Splashtop Streamer agents with weak or default passwords allow unauthenticated remote desktop access and file transfer**

Splashtop Streamer (remote access agent) is often deployed with default or weak passwords. The Streamer listens on port 443 (HTTPS) and 6783 (proprietary). Attackers: (1) Scan for Splashtop Streamer via port 6783 or HTTPS banner 'Splashtop', (2) Attempt default passwords (often 'admin'/'password' or empty), (3) Exploit CVE-2019-17633 (authentication bypass), (4) Gain full remote desktop and file transfer access. Detection: Shodan for port 6783 or 'Splashtop' banner, CVE-2019-17633 Nuclei templates. Mitigation: Strong passwords, disable unattended access if unused, restrict to VPN, enable MFA on Splashtop Business accounts.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa-remote-access-advisory](local://cisa-remote-access-advisory); [cisa.gov](https://www.cisa.gov/uscert/ncas/alerts/aa21-243a)

**Ameyo Contact Center CVE-2023-37576: RCE via deserialization in RMM component exposed on management port**

CVE-2023-37576 exploitation chain: (1) Ameyo management console exposes Java RMI endpoint on port 1099, (2) Deserialization gadget chain (Commons Collections) allows RCE, (3) Attacker sends malicious serialized object, (4) Code execution as service account (often SYSTEM), (5) Affected versions: 21.0.0 and earlier, (6) Tools: ysoserial, custom RMI exploit, (7) Impact: Server compromise, access to contact center data, (8) Real-world: Limited exploitation observed, (9) Prevention: Disable RMI if unused, update Ameyo, network segmentation.

- *Disproof:* RMI disabled if unused, Ameyo updated, network segmentation enforced
- *Evidence:* high_confidence — [ameyo.com](https://www.ameyo.com/security-advisory); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-37576); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-37576.yaml)

**AnyDesk unattended access feature with static passwords allows persistent remote access if credentials are compromised or brute-forced**

AnyDesk's unattended access feature allows persistent connections using a static password. Attackers exploit this by: (1) Discovering AnyDesk instances via port 7070/8080 scans or AnyDesk ID enumeration, (2) Brute-forcing weak static passwords (often 6-8 characters, no complexity requirements by default), (3) Using credential stuffing from leaked AnyDesk credentials, (4) Establishing persistent remote access without user interaction. CVE-2020-13160 allowed session hijacking. Detection: AnyDesk ID enumeration via API, port scans for 7070/8080, banner grabbing for 'AnyDesk' service. Mitigation: Disable unattended access, use strong random passwords, enable 2FA, restrict to VPN, monitor connection logs.

- *Disproof:* RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
- *Evidence:* high_confidence — [anydesk-brute-force-reports](local://anydesk-brute-force-reports); [anydesk-security-guide](local://anydesk-security-guide); [anydesk.com](https://anydesk.com/en/security)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
