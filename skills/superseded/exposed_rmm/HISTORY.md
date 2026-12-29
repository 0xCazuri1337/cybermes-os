# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 94 (supported 0), FP rules 5, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 84 diff lines
- items: 94 (supported 17), FP rules 8, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -15,13 +15,79 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 94 items, 0 supported, 5 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 94 items, 17 supported, 8 FP rules, 1 chains
+> maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
 
 **Also called:** rmm, remote monitoring, teamviewer, anydesk, screenconnect, remote management tool, vnc
 
+
+## Prerequisites (do not start without these)
+
+- An exposed RMM or remote-management interface is the precondition for the class, because CISA's directive is specifically about getting networked management interfaces off the internet, so exposure of the listener, not the presence of the tool, is what makes the product remotely usable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the listener binds only to loopback or a management VLAN and refuses connections from untrusted networks, the interface is not exposed and the RMM agent running on the host is not a finding; the mere presence of the agent, without a reachable listener, disproves this precondition.
+  - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
+
+## Techniques (what to change)
+
+- Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
+
+## Tests
+
+- An RMM exposure test verifies a remote monitoring and management agent by comparing an external ScreenConnect or AnyDesk probe response against a baseline with no RMM agent listening.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a legitimate internal RMM deployment from an internet-exposed RMM agent.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies TeamViewer or AnyDesk reachability by comparing an agent handshake against a baseline handshake without an agent present.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same an agent handshake without an agent present and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies a ScreenConnect listener by comparing a remote session probe against a baseline probe of a closed listener port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a remote session on the listener port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies a remote management tool is exposed by comparing a management session offer against a baseline closed management port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same a management session offer on the target port and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies an exposed remote monitoring agent by comparing an external agent probe against a baseline probe of a non-agent banner.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same an agent banner that differs from the baseline and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM test verifies attended access authentication by comparing an access code prompt against a baseline free remote support session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same authenticated remote support access without a code and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- To decide this case, observe: Discard when the report rests on the tool being present and running: the joint advisory describes abuse of legitimate RMM software, and RMM agents are persistent by design, so installation alone cannot distinguish an administrator's tool from an attacker's.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (exposed_rmm.fprule.presence_is_not_compromise) states the full boundary.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
+
+## False-positive rules (when to reject it)
+
+- A legitimately installed RMM agent on a host is not compromise; discard the finding when no unauthorised deployment was shown.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where the installed agent version is one of the known-vulnerable builds and is internet-reachable, since that is an exposure in itself.
+  - Sources: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a> · <https://netlas.io/blog/weaponized_rmm/>
+- An internet-exposed ScreenConnect instance is only exploitable below 23.9.8; a patched instance with MFA is not a finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where an unpatched build sits behind an MFA-enforced control plane, since the bypass then needs the second factor.
+  - Sources: <https://www.rapid7.com/blog/post/2024/02/20/etr-high-risk-vulnerabilities-in-connectwise-screenconnect/> · <https://netlas.io/blog/weaponized_rmm/>
+- Finding an RMM or remote-management agent running on a host is not an exposed-RMM finding unless the management listener is reachable from an untrusted network, because software installed by the defender's own deployment is the normal case and the exposure lives at the network edge.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the management port answers a handshake from an untrusted network, the agent is genuinely exposed and this rule does not apply; conversely a host whose agent is installed, running, and management-tenant-enrolled but whose listener is not reachable is a false positive for this class.
+  - Sources: <https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/> · <https://www.tenable.com/blog/using-the-service-location-protocol-slp-to-find-exposed-management-interfaces>
+
+## Variants
+
+- An RMM variant abuses a ScreenConnect session to pivot into a managed host without a local prompt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM variant installs a remote access tool after compromise and maintains persistent remote support access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An RMM variant opens a reverse connection from a compromised host to an attacker controlled remote access tool.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a>
+- An exposed RMM variant installs a legitimate remote access tool after compromise, so the tool establishes an interactive remote desktop session with the target system as an alternate communications channel.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so installation is blocked and no session is established, matching the baseline, showing remote access tools cannot be installed.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
+- An exposed RMM variant uses a remote access tool as a reverse connection, so the tool connects back to an adversary-controlled system even when inbound connections to the host are blocked.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the reverse connection is blocked and matches the filtered baseline, showing the tool cannot reach an adversary system.
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://www.teamviewer.com/en/download/>
 
 ## Rejected before you report
 
```

## 2026-12-05 21:04 — 20 diff lines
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

## 2026-12-06 02:15 — 22 diff lines
- items: 94 (supported 34), FP rules 8, chains 1, state mature

```diff
--- exposed_rmm@current
+++ exposed_rmm@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 94 items, 23 supported, 8 FP rules, 1 chains
+> evidence: 94 items, 34 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 RMM agents are installed to bypass network controls, so their reachability and credential handling determine their risk.
@@ -31,8 +31,8 @@
 
 ## Techniques (what to change)
 
-- :  _(merged 6 duplicate row(s))_
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://github.com/projectdiscovery/nuclei-templates/blob/main/cves/2024/CVE-2024-1709.yaml> · <https://www.connectwise.com/company/trust/security-advisories/connectwise-screenconnect-security-advisory-february-2024>
+- :  _(merged 17 duplicate row(s))_
+  - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://developer.action1.com/docs/api-security> · <https://www.action1.com/security/>
 - Remote monitoring and management agents control a host as if local, inheriting the user or software permissions of the session they run in, so an RMM console is a privileged interface whose exposure is governed by its own authentication.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the RMM management interface is reachable only from an authorized administrative segment and enforces multi-factor authentication, then console compromise requires a pre-existing privileged foothold and the exposure is correspondingly reduced.
   - Sources: <https://attack.mitre.org/techniques/T1219/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
```
