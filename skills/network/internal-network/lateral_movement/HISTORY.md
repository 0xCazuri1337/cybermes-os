# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 25 (supported 25), FP rules 6, chains 2, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 108 diff lines
- items: 25 (supported 25), FP rules 6, chains 2, state mature

```diff
--- lateral_movement@current
+++ lateral_movement@new
@@ -2,7 +2,7 @@
 id: "lateral_movement-hunting"
 name: "Lateral Movement"
 class_id: "lateral_movement"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Lateral Movement in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -162,3 +162,96 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/internal-network/lateral_movement/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id lateral_movement`
+
+
+## Purpose & Scope
+
+Hunting skill for **Lateral Movement** (class `lateral_movement`, surface `net`, CWE CWE-284, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 25 curated items (25 supported), 6 false-positive rules, 2 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+- Lateral movement is only demonstrable when one host is already under control with valid credentials and a reachable second host exists, so observed host-to-host reachability alone is not movement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the source-to-destination authentication in question is attributable to a scheduled task, a management agent, or an interactive logon by the account's own owner with no replayed credential, then the movement hypothesis for that pair is invalidated and the class should not be raised for it.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- 19.4% of AWS EC2 instances are overprivileged, 12.2% of third-party integrations can take over the whole account (Datadog 2025); Google (2025) finds overprivileged service accounts driving lateral movement. DIGEST's permissive-profile FP rule does not quantify this.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Every identity is scoped to least-privilege and a compromised low-privilege token cannot list/read resources outside its scope in a test.
+  - Sources: <https://services.google.com/fh/files/misc/threat_horizons_report_h1_2025.pdf> · <https://www.datadoghq.com/state-of-cloud-security/>
+- DCOM-Based Lateral Movement (MMC20, ShellWindows, Excel): Abusing DCOM objects for remote code execution without traditional execution vectors.  _(merged 1 duplicate row(s))_
+  - Sources: <https://enigma0x3.net/2017/01/05/lateral-movement-using-dcom/> · <https://github.com/rdrn/sharpcom> · <local://tool_output>
+- Lateral movement is a selection among the remote access protocols actually reachable between two hosts, so the movement choice is determined by reachability and each protocol's authentication model rather than by attacker preference.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no remote access protocol is reachable between the credentialed host and any other host in scope, then there is no lateral movement surface and credential reuse cannot extend beyond the current session.
+  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://www.rfc-editor.org/rfc/rfc4251.html>
+- Once a relay is confirmed by the attacker server's default Impacket NTLM challenge, the lateral-movement step is a session against the target's C$ or ADMIN$ share, dumping LSA secrets from Remote Registry including the computer account password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The relay server shows no default challenge or GUID and no relayed session is established, meaning the coerced Type-3 was dropped by the server and no credential was reusable, so no lateral movement occurred.
+  - Sources: <https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft> · <https://www.helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/>
+- Pass-the-Hash (PtH) - NTLM Hash Reuse: Authenticating as a user using only their NTLM hash without knowing the plaintext password.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/gentilkiwi/mimikatz> · <local://tool_output>
+- SMB-Based Lateral Movement (PsExec, SMBExec, atexec): Using SMB/RPC for remote command execution and file transfer across the network.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/secureauthcorp/impacket> · <local://tool_output>
+- WMI-Based Lateral Movement (wmiexec, WMIC, PowerShell): Using WMI/DCOM for remote command execution without SMB file transfer.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/secureauthcorp/impacket> · <https://posts.specterops.io/lateral-movement-wmi-11b0c2b5e5e8> · <local://tool_output>
+- WinRM-Based Lateral Movement (evil-winrm, Enter-PSSession): Using Windows Remote Management (WinRM) over HTTP/HTTPS for remote shell access.  _(merged 1 duplicate row(s))_
+  - Sources: <https://github.com/Hackplayers/evil-winrm> · <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enter-pssession> · <local://tool_output>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: The observable that triggers this false positive is remote code execution on a target host achieved with valid domain or local credentials over SMB, WMI, WinRM, or RDP, filed as lateral movement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (lateral_movement.fp_rule.remote_admin_session_is_expected_er_activity) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1021/> · <https://redcanary.com/threat-detection-report/techniques/windows-management-instrumentation/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
+
+
+## Validation & False-Positive Rejection
+
+- Lateral movement that requires exploring the network to find the target then pivoting through systems proves movement when the path to the target only succeeds after pivoting.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the target is reachable directly without pivoting and the result matches the baseline, so no lateral movement was required. The distinguishing check is the target reachability without versus with the pivot.
+  - Sources: <https://attack.mitre.org/tactics/TA0008/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **Lateral movement to a privileged host: a domain admin session was present on a machine my foothold account could reach** — killed by: the session was the account owner operating their own account interactively from their normal station; real operators likewise reuse long-lived legitimate tickets to gain legitimate access rather than minting new authentications
+- **A remote logon to an administrative share on a peer host is evidence of lateral movement.** — killed by: The logon used valid domain credentials in the approved remote administration tooling and the identical pattern recurs across many source hosts on a scheduled cycle, so it is the sanctioned access path rather than a pivot; no credential was reused from memory or dump.
+- **A host reachable from another host proves lateral movement is possible** — killed by: the authentication from the first host was rejected and the second host required its own credentials, so no movement occurred
+- **Shared credentials on two hosts prove lateral movement will occur** — killed by: the shared credential was rejected on the second host, so the credential's presence did not enable movement
+- **A remote logon that authenticates with valid domain or local credentials over SMB, WMI, WinRM, or RDP is expected ER and administration activity; do not file remote code execution as a finding unless the credentials were obtained in the same engagement, since the technique and the artefact are identical whether the operator is an attacker or a responder.** — killed by: The same session is preceded in the same engagement by credential-dumping or credential-access telemetry for that account, or the authenticating account is not one assigned to the source host's operators, which establishes that the credential was obtained by the test rather than issued to the tester.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-284
+- Related classes: `exposed_services`, `smb`, `internal_recon`, `info_disclosure`, `ad_enumeration`
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```

## 2026-12-27 12:28 — 20 diff lines
- items: 25 (supported 25), FP rules 6, chains 3, state mature

```diff
--- lateral_movement@current
+++ lateral_movement@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-284 · OWASP —
-> evidence: 25 items, 25 supported, 6 FP rules, 2 chains
+> evidence: 25 items, 25 supported, 6 FP rules, 3 chains
 > maturity: **mature**
 
 Movement is a choice among protocols available between two hosts, so the choice depends on what is reachable and what each protocol authenticates.
@@ -166,7 +166,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **Lateral Movement** (class `lateral_movement`, surface `net`, CWE CWE-284, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 25 curated items (25 supported), 6 false-positive rules, 2 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **Lateral Movement** (class `lateral_movement`, surface `net`, CWE CWE-284, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 25 curated items (25 supported), 6 false-positive rules, 3 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
```
