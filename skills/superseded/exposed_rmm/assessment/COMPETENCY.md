# Methodology — Remote Monitoring and Management Abuse

> Derived from 34 verified items. Regenerate with `python -m wks.methodgen --class exposed_rmm --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.

**References.** CWE-200

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.**

The primitive gives you: an authenticated-or-not remote management channel on a host. Tenable's position is that CISA Binding Operational Directive 23-02 instructs agencies to get management interfaces off the internet in order to mitigate risk, which defines exposure at the network edge rather than at the agent, and that exposed management interfaces are valuable entry points for attackers. The precondition the next link needs is that a management session, once established, is a full command channel rather than a read-only console: Microsoft describes a campaign where remote control established via RMM tools was then used to run PowerShell and silently install a malicious MSI, which is the shape the next link consumes. Observation that proves this segment: the management listener answers from an untrusted network and the established session accepts a command that changes host state.

- *Disproof:* If the listener binds only to loopback or a management VLAN and refuses connections from untrusted networks, the interface is not exposed and the RMM agent running on the host is not a finding; the mere presence of the agent, without a reachable listener, disproves this precondition.
- *Evidence:* high_confidence — [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/); [tenable.com](https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces)

## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.**

The defining property of an RMM tool is exactly the security problem: it grants remote control of a computer as if the operator were sitting at it, inheriting that user or software's permissions. So the RMM agent is a privileged access path by design, installed to operate across network controls — which is why it is a high-value target rather than a utility. The two questions to ask are therefore about the console, not the endpoint: is the RMM management interface reachable from where it should not be, and is its authentication strong enough to resist the credential attacks documented as common against remote management surfaces. Vendor and group reporting in ATT&CK (tooling used to deploy malware from an already-compromised host) confirms the operational reality that these consoles are used as distribution and access infrastructure. Multi-factor authentication on the console is the specific control that changes the exposure.

- *Disproof:* If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [action1.com](https://www.action1.com/security/); [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [connectwise.com](https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory-february-2024); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/003/); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [connectwise.com](https://www.connectwise.com/company/trust/security-advisories)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1195/002/); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [helpdesk.kaseya.com](https://helpdesk.kaseya.com/hc/en-us/articles/4409789531281)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [github.com](https://github.com/Ylianst/MeshCentral/blob/master/docs/security.md); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2022-2312)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2023/CVE-2023-49068.yaml); [horizon3.ai](https://www.horizon3.ai/n-able-n-central-vulnerabilities-cve-2023-49068-cve-2023-49069/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf); [remoteutilities.com](https://www.remoteutilities.com/support/docs/security/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [github.com](https://github.com/rustdesk/rustdesk/issues?q=security); [rustdesk.com](https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa.gov](https://www.cisa.gov/uscert/ncas/alerts/aa21-243a); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2019-17633)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/); [cisa.gov](https://www.cisa.gov/uscert/ncas/alerts/aa21-243a); [community.teamviewer.com](https://community.teamviewer.com/t5/Knowledge-Base/Security-Best-Practices/ta-p/5265)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a); [crowdstrike.com](https://www.crowdstrike.com/blog/blackcat-ransomware-rmm-compromise/); [huntress.com](https://www.huntress.com/blog/rmm-agent-hijacking-ransomware)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [ameyo.com](https://www.ameyo.com/security); [blog.detectify.com](https://blog.detectify.com/2024/01/15/rmm-vulnerabilities-msps/); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/vulnerabilities/generic/ameyo-default-creds.yaml)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [anydesk.com](https://anydesk.com/en/security); [attack.mitre.org](https://attack.mitre.org/techniques/T1219/002/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1219/004/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf); [datto.com](https://www.datto.com/resources/security-bulletins)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/topics/cybersecurity-best-practices/managed-service-providers); [datto.com](https://www.datto.com/resources/security-advisories); [help.datto.com](https://help.datto.com/s/article/Component-Signing-and-Verification)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [cisa.gov](https://www.cisa.gov/news-events/alerts/2021/07/03/cisa-releases-guidance-kaseya-vsa-ransomware-attack); [github.com](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2021/CVE-2021-30116.yaml); [helpdesk.kaseya.com](https://helpdesk.kaseya.com/hc/en-gb/articles/4415525042065-Security-Advisory-Kaseya-VSA-Vulnerabilities)

**: **

Evidence:
Tool output: 
Reproduction:

- *Evidence:* supported — [attack.mitre.org](https://attack.mitre.org/techniques/T1195/002/); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/aaa23-100a_rmm_cybersecurity_advisory_508c.pdf); [n-able.com](https://www.n-able.com/company/trust-center/security-advisories)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.**

Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's. It survives when the agent was installed during the engagement window, or connects to attacker-controlled relay infrastructure.

- *Disproof:* Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a); [netlas.io](https://netlas.io/blog/weaponized_rmm/)

**An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.**

Discard when the exposed instance was already upgraded: the Rapid7 analysis states all versions before 23.9.8 are vulnerable to the authentication bypass and path traversal issues, so a current build with enforcement enabled has no auth bypass. It survives when the instance answered on a vulnerable version and a new administrative account could be created unauthenticated.

- *Disproof:* Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
- *Evidence:* high_confidence — [netlas.io](https://netlas.io/blog/weaponized_rmm/); [rapid7.com](https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/)

**Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.**

The reason this is an FP class rather than a real finding: Microsoft observed a campaign distributing a masqueraded RMM installer through meeting invitations and PDF-themed lures, so the presence of the agent is exactly what both a legitimate deployment and an attack look like from the endpoint alone, and the deceptive filename is what distinguishes them rather than the running process. Tenable's exposure framing is the same: the directive is to get management interfaces off the internet, which places the control on reachability, not on the software inventory. The test that resolves it: from an untrusted source network, attempt a protocol handshake against the vendor's management port. A refusal or filtered packet proves there is no exposure and the agent is a false positive; a completed handshake means the exposure is real and the finding stands, regardless of how the agent got there.

- *Disproof:* If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
- *Evidence:* high_confidence — [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/); [tenable.com](https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Reconnaissance signals, Validation, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
