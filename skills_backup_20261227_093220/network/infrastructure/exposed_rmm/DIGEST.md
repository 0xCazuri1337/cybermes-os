<!-- GENERATED from db/wks.db — do not edit -->
# Remote Monitoring and Management Abuse

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 94 items, 34 supported, 8 FP rules, 1 chains

RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.

**Aliases:** rmm, remote monitoring, teamviewer, anydesk, screenconnect, remote management tool, vnc

## Prerequisite

- **An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.**  
  `high_confidence` · score 0.808 · disproved by: If the listener binds only to loopback or a management VLAN and refuses connections from untrusted networks, the interface is not exposed and the RMM agent running on the host is not a finding; the mere presence of the agent, without a reachable listener, disproves this precondition.
  sources: <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>

## Technique

- **Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.**  
  `high_confidence` · score 0.8415 · disproved by: If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://developer.action1.com/docs/api-security> · <https://www.action1.com/security/> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.reddit.com/r/msp/comments/action1_compromise/>
- **: **  
  `supported` · score 0.6715
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml> · <https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory-february-2024> · <https://www.huntress.com/blog/connectwise-screenconnect-cve-2024-1709-cve-2024-1708> · <https://www.rapid7.com/blog/post/2024/02/21/cve-2024-1709-and-cve-2024-1708-connectwise-screenconnect-vulnerabilities/>
- **: **  
  `supported` · score 0.6715
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attack.mitre.org/techniques/T1219/003/> · <https://nvd.nist.gov/vuln/detail/CVE-2024-1709> · <https://www.connectwise.com/company/trust/security-advisories> · <https://www.huntress.com/blog/cve-2024-1709-connectwise-screenconnect-exploitation>
- **: **  
  `supported` · score 0.6715
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attack.mitre.org/techniques/T1195/002/> · <https://helpdesk.kaseya.com/hc/en-us/articles/4409789531281> · <https://nvd.nist.gov/vuln/detail/CVE-2021-30116> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-188a>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://github.com/Ylianst/MeshCentral/blob/master/docs/security.md> · <https://github.com/Ylianst/MeshCentral/wiki/Hardening> · <https://nvd.nist.gov/vuln/detail/CVE-2022-2312> · <https://www.shodan.io/search?query=MeshCentral>
- **: **  
  `supported` · score 0.6715
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-49068.yaml> · <https://www.horizon3.ai/n-able-n-central-vulnerabilities-cve-2023-49068-cve-2023-49069/> · <https://www.n-able.com/resources/security-advisories> · <https://www.rapid7.com/blog/post/2023/12/14/n-able-n-central-vulnerabilities-cve-2023-49068-cve-2023-49069/>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.remoteutilities.com/support/docs/ports/> · <https://www.remoteutilities.com/support/docs/security/> · <https://www.shodan.io/search?query=Remote+Utilities>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://github.com/rustdesk/rustdesk/issues?q=security> · <https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/> · <https://rustdesk.com/docs/en/self-host/security/> · <https://www.shodan.io/search?query=RustDesk>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://nvd.nist.gov/vuln/detail/CVE-2019-17633> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-243a> · <https://www.shodan.io/search?query=Splashtop> · <https://www.splashtop.com/security>
- **: **  
  `supported` · score 0.6715
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://community.teamviewer.com/t5/Knowledge-Base/Security-Best-Practices/ta-p/5265> · <https://nvd.nist.gov/vuln/detail/CVE-2020-13699> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-243a> · <https://www.shodan.io/search?query=TeamViewer>
- **: **  
  `supported` · score 0.6165
  sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a> · <https://www.crowdstrike.com/blog/blackcat-ransomware-rmm-compromise/> · <https://www.huntress.com/blog/rmm-agent-hijacking-ransomware> · <https://www.mandiant.com/resources/blog/ransomware-actors-compromise-rmm> · <https://www.nist.gov/publications/securing-managed-service-providers-rmm>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.detectify.com/2024/01/15/rmm-vulnerabilities-msps/> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/vulnerabilities/generic/ameyo-default-creds.yaml> · <https://github.com/rmm-hunter/rmm-scanner> · <https://www.ameyo.com/security> · <https://www.shodan.io/search?query=Ameyo+ServiceDesk>
- **: **  
  `supported` · score 0.6165
  sources: <https://anydesk.com/en/security> · <https://attack.mitre.org/techniques/T1219/002/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-13160> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.reddit.com/r/sysadmin/comments/anydesk_brute_force/>
- **: **  
  `supported` · score 0.6165
  sources: <https://attack.mitre.org/techniques/T1219/004/> · <https://nvd.nist.gov/vuln/detail/CVE-2022-2313> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.datto.com/resources/security-bulletins> · <https://www.huntress.com/blog/datto-rmm-security>
- **: **  
  `supported` · score 0.6165
  sources: <https://help.datto.com/s/article/Component-Signing-and-Verification> · <https://www.cisa.gov/topics/cybersecurity-best-practices/managed-service-providers> · <https://www.datto.com/resources/security-advisories> · <https://www.huntress.com/blog/datto-rmm-vulnerabilities> · <https://www.mspsecurity.io/datto-rmm-vulnerabilities/>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2021/CVE-2021-30116.yaml> · <https://helpdesk.kaseya.com/hc/en-gb/articles/4415525042065-Security-Advisory-Kaseya-VSA-Vulnerabilities> · <https://www.cisa.gov/news-events/alerts/2021/07/03/cisa-releases-guidance-kaseya-vsa-ransomware-attack> · <https://www.huntress.com/blog/kaseya-vsa-ransomware-attack> · <https://www.mandiant.com/resources/blog/kaseya-vsa-ransomware-supply-chain>
- **: **  
  `supported` · score 0.6165
  sources: <https://attack.mitre.org/techniques/T1195/002/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-10148> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-008a> · <https://www.n-able.com/company/trust-center/security-advisories>

## Test

- **An RMM test verifies an exposed remote monitoring agent by comparing an external agent probe against a baseline probe of a non-agent banner.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request shows the same an agent banner that differs from the baseline and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM test verifies attended access authentication by comparing an access code prompt against a baseline free remote support session.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request shows the same authenticated remote support access without a code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM test verifies a remote management tool is exposed by comparing a management session offer against a baseline closed management port.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request shows the same a management session offer on the target port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM test verifies a ScreenConnect listener by comparing a remote session probe against a baseline probe of a closed listener port.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request shows the same a remote session on the listener port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM test verifies TeamViewer or AnyDesk reachability by comparing an agent handshake against a baseline handshake without an agent present.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request shows the same an agent handshake without an agent present and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM exposure test verifies a remote monitoring and management agent by comparing an external ScreenConnect or AnyDesk probe response against a baseline with no RMM agent listening.**  
  `high_confidence` · score 0.916 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a legitimate internal RMM deployment from an internet-exposed RMM agent.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.**  
  `high_confidence` · score 0.893 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
  sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>

## Fp Rule

- **A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.**  
  `high_confidence` · score 0.874 · disproved by: Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
  sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
- **An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
  sources: <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/> · <https://netlas.io/blog/weaponized_rmm/>
- **Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.**  
  `high_confidence` · score 0.7995 · disproved by: If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
  sources: <https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>

## Variant

- **An RMM variant installs a remote access tool after compromise and maintains persistent remote support access.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM variant opens a reverse connection from a compromised host to an attacker controlled remote access tool.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An RMM variant abuses a ScreenConnect session to pivot into a managed host without a local prompt.**  
  `high_confidence` · score 0.952 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
- **An exposed RMM variant installs a legitimate remote access tool after compromise, so the tool establishes an interactive remote desktop session with the target system as an alternate communications channel.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so installation is blocked and no session is established, matching the baseline, showing remote access tools cannot be installed.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
- **An exposed RMM variant uses a remote access tool as a reverse connection, so the tool connects back to an adversary-controlled system even when inbound connections to the host are blocked.**  
  `high_confidence` · score 0.888 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the reverse connection is blocked and matches the filtered baseline, showing the tool cannot reach an adversary system.
  sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>

## False-positive rules

- **Hypothesis:** An installed remote monitoring and management agent on a workstation is evidence of compromise.
  - **Invalidated by:** The install timestamp falls inside the approved deployment window, the binary matches the vendor-signed package in the software distribution system, and no management listener answered from outside the corporate network; the agent was deployed, not implanted.
  - **Rule:** An RMM agent's presence is a deployment fact, not a finding. Report it only when install time or signing identity departs from the deployment record, or when a management interface answers from a network that policy forbids.

- **Hypothesis:** An RMM agent on a host proves remote access is exposed
  - **Invalidated by:** the unauthenticated connection was rejected and no session was established, so the agent did not expose remote access
  - **Rule:** an RMM agent's presence is not exposed access; require an unauthenticated or low-privilege RMM session to actually be established

- **Hypothesis:** An RMM port open to the network proves the host can be taken over
  - **Invalidated by:** the invalid-credential attempt was rejected and no desktop or shell was reached, so the open port did not yield takeover
  - **Rule:** an open RMM port is not takeover; require a session that actually reaches a desktop or shell before reporting exposed RMM

- **Hypothesis:** Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.
  - **Invalidated by:** If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
  - **Rule:** Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.

- **Hypothesis:** An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.
  - **Invalidated by:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
  - **Rule:** An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.

## Related classes (via chains)

- `supply_chain` Dependency / Supply-Chain Risk (3 chains)
