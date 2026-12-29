# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 94 (supported 17), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 20:43 — 20 diff lines
- items: 94 (supported 23), FP rules 8, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 94 items, 17 supported, 8 FP rules, 1 chains
+> evidence: 94 items, 23 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -31,6 +31,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 6 duplicate row(s))_
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml> · <https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory-february-2024>
 - Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
```

## 2026-12-05 21:38 — 132 diff lines
- items: 9 (supported 8), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -15,103 +15,40 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 94 items, 23 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 9 items, 8 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
 
 **Also called:** rmm, remote monitoring, teamviewer, anydesk, screenconnect, remote management tool, vnc
 
 
-## Prerequisites (do not start without these)
-
-- An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the listener binds only to loopback or a management VLAN and refuses connections from untrusted networks, the interface is not exposed and the RMM agent running on the host is not a finding; the mere presence of the agent, without a reachable listener, disproves this precondition.
-  - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
-
 ## Techniques (what to change)
 
-- :  _(merged 6 duplicate row(s))_
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml> · <https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory-february-2024>
-- Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-
-## Tests
-
-- An RMM exposure test verifies a remote monitoring and management agent by comparing an external ScreenConnect or AnyDesk probe response against a baseline with no RMM agent listening.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a legitimate internal RMM deployment from an internet-exposed RMM agent.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM test verifies TeamViewer or AnyDesk reachability by comparing an agent handshake against a baseline handshake without an agent present.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request shows the same an agent handshake without an agent present and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM test verifies a ScreenConnect listener by comparing a remote session probe against a baseline probe of a closed listener port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request shows the same a remote session on the listener port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM test verifies a remote management tool is exposed by comparing a management session offer against a baseline closed management port.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request shows the same a management session offer on the target port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM test verifies an exposed remote monitoring agent by comparing an external agent probe against a baseline probe of a non-agent banner.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request shows the same an agent banner that differs from the baseline and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM test verifies attended access authentication by comparing an access code prompt against a baseline free remote support session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request shows the same authenticated remote support access without a code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
-  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
-
-## False-positive rules (when to reject it)
-
-- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
-  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
-- An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
-  - Sources: <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/> · <https://netlas.io/blog/weaponized_rmm/>
-- Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
-  - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
-
-## Variants
-
-- An RMM variant abuses a ScreenConnect session to pivot into a managed host without a local prompt.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM variant installs a remote access tool after compromise and maintains persistent remote support access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An RMM variant opens a reverse connection from a compromised host to an attacker controlled remote access tool.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
-- An exposed RMM variant installs a legitimate remote access tool after compromise, so the tool establishes an interactive remote desktop session with the target system as an alternate communications channel.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so installation is blocked and no session is established, matching the baseline, showing remote access tools cannot be installed.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
-- An exposed RMM variant uses a remote access tool as a reverse connection, so the tool connects back to an adversary-controlled system even when inbound connections to the host are blocked.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the reverse connection is blocked and matches the filtered baseline, showing the tool cannot reach an adversary system.
-  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
-
-## Rejected before you report
-
-- **An installed remote monitoring and management agent on a workstation is evidence of compromise.**
-  - Killed by: The install timestamp falls inside the approved deployment window, the binary matches the vendor-signed package in the software distribution system, and no management listener answered from outside the corporate network; the agent was deployed, not implanted.
-  - Rule: An RMM agent's presence is a deployment fact, not a finding. Report it only when install time or signing identity departs from the deployment record, or when a management interface answers from a network that policy forbids.
-- **An RMM agent on a host proves remote access is exposed**
-  - Killed by: the unauthenticated connection was rejected and no session was established, so the agent did not expose remote access
-  - Rule: an RMM agent's presence is not exposed access; require an unauthenticated or low-privilege RMM session to actually be established
-- **An RMM port open to the network proves the host can be taken over**
-  - Killed by: the invalid-credential attempt was rejected and no desktop or shell was reached, so the open port did not yield takeover
-  - Rule: an open RMM port is not takeover; require a session that actually reaches a desktop or shell before reporting exposed RMM
-- **Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.**
-  - Killed by: If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
-  - Rule: Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.
-- **An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.**
-  - Killed by: Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
-  - Rule: An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.
-
-## Chains to
-
-- `supply_chain` (3 shared chain(s))
+- Action1 RMM CVE-2023-47218: SSRF in web console leading to cloud metadata access and lateral movement  _(merged 1 duplicate row(s))_
+  - **Disproof:** Internal metadata access blocked, webhook URLs validated, Action1 updated
+  - Sources: <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-47218> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-47218.yaml> · <https://github.com/swisskyrepo/SSRFmap>
+- Ameyo Contact Center CVE-2023-37576: RCE via deserialization in RMM component exposed on management port  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMI disabled if unused, Ameyo updated, network segmentation enforced
+  - Sources: <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-37576> · <https://github.com/frohoff/ysoserial> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-37576.yaml>
+- ConnectWise ScreenConnect CVE-2024-1709: Authentication bypass via path traversal in setup wizard leading to RCE  _(merged 1 duplicate row(s))_
+  - **Disproof:** ScreenConnect updated to 23.9.8+, /Setup access restricted, WAF rules for path traversal deployed
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attackerkb.com/topics/6VvZsX8qR6/cve-2024-1709> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml>
+- Datto RMM CVE-2022-2313: Authentication bypass via weak JWT validation allowing full platform compromise  _(merged 1 duplicate row(s))_
+  - **Disproof:** JWT secrets rotated and strengthened, Datto RMM updated
+  - Sources: <https://bishopfox.com/blog/datto-rmm-authentication-bypass> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-2313> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-2313.yaml>
+- Generic RMM Agent Hijack: Compromise RMM agent communication to deploy payloads to managed fleet  _(merged 1 duplicate row(s))_
+  - **Disproof:** Certificate pinning enforced, agent integrity verification active, MFA on management console, network segmentation
+  - Sources: <https://attack.mitre.org/techniques/T1546/008/> · <https://github.com/attckr/rmm-protocol-analysis> · <https://www.cisa.gov/sites/default/files/publications/cri_rmm_security_guide_508c.pdf>
... (truncated)
```

## 2026-12-05 22:18 — 21 diff lines
- items: 9 (supported 9), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 9 items, 8 supported, 0 FP rules, 0 chains
+> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -43,6 +43,9 @@
 - Kaseya VSA CVE-2021-30116: Authentication bypass in VSA web interface leading to supply chain ransomware  _(merged 1 duplicate row(s))_
   - **Disproof:** VSA patched, admin interface restricted, agent deployments monitored
   - Sources: <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2021/CVE-2021-30116.yaml> · <https://www.cisa.gov/news-events/alerts/2021/07/03/cisa-releases-guidance-kaseya-vsa-supply-chain-ransomware-attack> · <https://www.kaseya.com/resources/kaseya-vsa-security-advisory/>
+- N-able N-central CVE-2023-45767: SQL injection in web console leading to authentication bypass and RCE  _(merged 1 duplicate row(s))_
+  - **Disproof:** N-central updated to 2023.3+, WAF rules for SQLi deployed, MFA on admin console enforced
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-45767.yaml> · <https://www.horizon3.ai/n-able-n-central-sql-injection-cve-2023-45767/>
 - Pulseway RMM CVE-2022-30152: RCE via insecure deserialization in web API endpoint  _(merged 1 duplicate row(s))_
   - **Disproof:** Pulseway updated, unused API endpoints disabled, WAF rules for deserialization deployed
   - Sources: <https://codewhitesec.blogspot.com/2022/06/pulseway-rmm-rce-cve-2022-30152.html> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-30152> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-30152.yaml>
```

## 2026-12-06 00:36 — 77 diff lines
- items: 20 (supported 20), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 9 items, 9 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> evidence: 20 items, 20 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
 
@@ -28,30 +28,63 @@
 - Action1 RMM CVE-2023-47218: SSRF in web console leading to cloud metadata access and lateral movement  _(merged 1 duplicate row(s))_
   - **Disproof:** Internal metadata access blocked, webhook URLs validated, Action1 updated
   - Sources: <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-47218> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-47218.yaml> · <https://github.com/swisskyrepo/SSRFmap>
+- Action1 RMM cloud instances with default credentials and weak MFA enrollment allow unauthorized access to managed endpoints  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://developer.action1.com/docs/api-security> · <https://www.action1.com/security/>
 - Ameyo Contact Center CVE-2023-37576: RCE via deserialization in RMM component exposed on management port  _(merged 1 duplicate row(s))_
   - **Disproof:** RMI disabled if unused, Ameyo updated, network segmentation enforced
   - Sources: <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-37576> · <https://github.com/frohoff/ysoserial> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-37576.yaml>
+- AnyDesk unattended access feature with static passwords allows persistent remote access if credentials are compromised or brute-forced  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://anydesk.com/en/security> · <https://attack.mitre.org/techniques/T1219/002/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-13160>
+- ConnectWise ScreenConnect (formerly ConnectWise Control) servers exposed to the internet are actively targeted for initial access via CVE-2024-1709 and authentication bypasses  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attack.mitre.org/techniques/T1219/003/> · <https://nvd.nist.gov/vuln/detail/CVE-2024-1709>
 - ConnectWise ScreenConnect CVE-2024-1709: Authentication bypass via path traversal in setup wizard leading to RCE  _(merged 1 duplicate row(s))_
   - **Disproof:** ScreenConnect updated to 23.9.8+, /Setup access restricted, WAF rules for path traversal deployed
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attackerkb.com/topics/6VvZsX8qR6/cve-2024-1709> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml>
 - Datto RMM CVE-2022-2313: Authentication bypass via weak JWT validation allowing full platform compromise  _(merged 1 duplicate row(s))_
   - **Disproof:** JWT secrets rotated and strengthened, Datto RMM updated
   - Sources: <https://bishopfox.com/blog/datto-rmm-authentication-bypass> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-2313> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-2313.yaml>
+- Datto RMM agents with exposed web interfaces allow credential theft via CVE-2022-2313 and weak default configurations, leading to MSP compromise  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/004/> · <https://nvd.nist.gov/vuln/detail/CVE-2022-2313> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf>
 - Generic RMM Agent Hijack: Compromise RMM agent communication to deploy payloads to managed fleet  _(merged 1 duplicate row(s))_
   - **Disproof:** Certificate pinning enforced, agent integrity verification active, MFA on management console, network segmentation
   - Sources: <https://attack.mitre.org/techniques/T1546/008/> · <https://github.com/attckr/rmm-protocol-analysis> · <https://www.cisa.gov/sites/default/files/publications/cri_rmm_security_guide_508c.pdf>
 - Kaseya VSA CVE-2021-30116: Authentication bypass in VSA web interface leading to supply chain ransomware  _(merged 1 duplicate row(s))_
   - **Disproof:** VSA patched, admin interface restricted, agent deployments monitored
   - Sources: <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2021/CVE-2021-30116.yaml> · <https://www.cisa.gov/news-events/alerts/2021/07/03/cisa-releases-guidance-kaseya-vsa-supply-chain-ransomware-attack> · <https://www.kaseya.com/resources/kaseya-vsa-security-advisory/>
+- Kaseya VSA on-premise servers are targeted for supply chain attacks via SQL injection (CVE-2021-30116) and authentication bypass, enabling mass ransomware deployment  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://attack.mitre.org/techniques/T1195/002/> · <https://helpdesk.kaseya.com/hc/en-us/articles/4409789531281>
+- MeshCentral self-hosted instances exposed to internet with default credentials allow full device management and remote shell access  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://github.com/Ylianst/MeshCentral/blob/master/docs/security.md> · <https://github.com/Ylianst/MeshCentral/wiki/Hardening>
+- N-able N-central (formerly SolarWinds MSP) servers exposed to internet are targeted for CVE-2020-10148 (RCE) and credential harvesting via exposed APIs  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1195/002/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-10148> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf>
 - N-able N-central CVE-2023-45767: SQL injection in web console leading to authentication bypass and RCE  _(merged 1 duplicate row(s))_
   - **Disproof:** N-central updated to 2023.3+, WAF rules for SQLi deployed, MFA on admin console enforced
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-45767.yaml> · <https://www.horizon3.ai/n-able-n-central-sql-injection-cve-2023-45767/>
 - Pulseway RMM CVE-2022-30152: RCE via insecure deserialization in web API endpoint  _(merged 1 duplicate row(s))_
   - **Disproof:** Pulseway updated, unused API endpoints disabled, WAF rules for deserialization deployed
   - Sources: <https://codewhitesec.blogspot.com/2022/06/pulseway-rmm-rce-cve-2022-30152.html> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-30152> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2022/CVE-2022-30152.yaml>
+- Remote Utilities Host (RU Host) agents exposed with default 'Admin' account and no password allow full remote control and file transfer  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf> · <https://www.remoteutilities.com/support/docs/ports/>
+- RustDesk self-hosted servers (hbbs/hbbr) exposed with default configurations allow unauthorized remote access and ID enumeration  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://github.com/rustdesk/rustdesk/issues?q=security> · <https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/>
 - SolarWinds RMM CVE-2024-28995: Authentication bypass in web portal leading to credential theft and lateral movement  _(merged 1 duplicate row(s))_
   - **Disproof:** SolarWinds RMM updated, MFA enforced, login anomalies monitored
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-28995.yaml> · <https://www.bleepingcomputer.com/news/security/solarwinds-rmm-flaw-lets-attackers-bypass-mfa-steal-credentials/>
+- Splashtop Streamer agents with weak or default passwords allow unauthenticated remote desktop access and file transfer  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://nvd.nist.gov/vuln/detail/CVE-2019-17633> · <https://www.cisa.gov/uscert/ncas/alerts/aa21-243a>
+- TeamViewer instances exposed to the internet with weak or default passwords allow unauthenticated remote access and full system control  _(merged 1 duplicate row(s))_
+  - **Disproof:** RMM agent not internet-exposed, MFA enforced, access restricted to management network, agent hardened
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://community.teamviewer.com/t5/Knowledge-Base/Security-Best-Practices/ta-p/5265> · <https://nvd.nist.gov/vuln/detail/CVE-2020-13699>
 
 
 ## Hunt procedure
```
