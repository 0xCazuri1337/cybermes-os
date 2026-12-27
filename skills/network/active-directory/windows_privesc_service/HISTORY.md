# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 120 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -2,7 +2,7 @@
 id: "windows_privesc_service-hunting"
 name: "Windows Privilege Escalation via Service and Named-Pipe Abuse"
 class_id: "windows_privesc_service"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Windows Privilege Escalation via Service and Named-Pipe Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -151,3 +151,108 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/windows_privesc_service/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_service`
+
+
+## Purpose & Scope
+
+Hunting skill for **Windows Privilege Escalation via Service and Named-Pipe Abuse** (class `windows_privesc_service`, surface `ad`, CWE CWE-269, OWASP A04:2021). Scope: detect and validate this weakness class against in-scope targets only. 26 curated items (26 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+Target access, scope confirmation and credentials as required by the engagement. Record every input in the evidence bundle before testing.
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A Windows service can start automatically at system boot and run with no user logged on, so a service created by an administrator executes under SYSTEM at every boot regardless of who is authenticated.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no marker file is written after the reboot and the boot process list matches the baseline, so the installed service does not execute at boot The distinguishing check is the marker file written after reboot versus the boot process list without the test service installed If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
+- A service object whose DACL grants a non-administrator SERVICE_CHANGE_CONFIG lets that user call ChangeServiceConfig and rewrite the service binary path the Service Control Manager runs, so the next start of that service executes attacker-chosen code as the service account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when `sc sdshow <service>` shows no non-administrator ACE carrying SERVICE_CHANGE_CONFIG or WRITE_DAC, or when the SCM refuses or resets the rewritten binpath: the reconfigured command must actually be the one launched under the service account, and a service that is disabled and cannot be started demonstrates no execution.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
+- A service registry key where a non-administrator holds only KEY_CREATE_SUB_KEY cannot have its existing values edited, but creating the legacy Performance subkey with Library, Open, Collect and Close names makes the next privileged performance counter consumer load an attacker-chosen DLL inside its own process, so subkey-only write access becomes privilege escalation as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service key grants the caller no subkey-create right, when a `Disable Performance Counters` value already exists on that key, or when the only consumer reachable is a process the attacker already controls (perfmon run as the attacker) - the DLL has to load inside a process that is already SYSTEM for the escalation to hold.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/perfctrs/about-performance-counters> · <https://learn.microsoft.com/en-us/windows/win32/perfctrs/creating-the-applications-performance-key> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md>
+- An endpoint agent's SYSTEM service that accepts the update server address over an unauthenticated localhost IPC channel and installs whatever MSI that server returns lets a local user redirect the service's update source, so the SYSTEM service's own installer runs attacker code as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the agent pins its update endpoint to a fixed allow-list that refuses the rogue host, when it validates the returned package against a vendor certificate chain rather than any publicly-signed certificate, or when the IPC command needs an administrator-authenticated token: without both the redirect and the attacker-signed MSI install succeeding, the service never runs attacker code.
+  - Sources: <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-0309> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md>
+- An unquoted service path containing spaces lets an attacker place a malicious executable at an earlier search location to gain SYSTEM privileges.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The service path is fully quoted, or no writable directory exists in the resolution chain.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
+- Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The pipe server never impersonates its client, or no privileged client can reach the pipe.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The target service has no trigger registered, or the condition cannot be satisfied from the attacker's context.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- Starting dormant built-in services such as RemoteRegistry, WebClient/WebDAV or EFS creates new RPC and named-pipe listeners, so a mere service-start primitive chains into further attack surface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The services cannot be started by a non-privileged caller, or starting them exposes no new listeners.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- The service binary path (ImagePath) in the registry decides which executable the service control manager launches, so a registry write to a service key is equivalent to control over the service binary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service configuration is unchanged after the modification attempt and matches the no-write-access control, so registry access does not control the executable path The distinguishing check is the service registry configuration after the modification versus the configuration of the no-write-access control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A service control manager lock that requires LockServiceDatabase proves database control when a caller can hold the lock, because only a holder can serialize service database changes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when acquiring the lock does not change the lock status or block concurrent changes, so the caller does not control the database. The distinguishing check is the concurrent change result while the lock is held versus the baseline unheld state.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- Replacing a Windows service ImagePath registry value with a new binary persists malicious execution across reboot, because the service control manager launches the new binary every time the service starts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no marker file appears after the reboot and the service registry value is unchanged from the baseline, so the ImagePath replacement did not persist execution The distinguishing check is the marker file after reboot versus the unchanged service registry value in the control baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A service running as SYSTEM proves privilege escalation** — killed by: the service binary and configuration were writable only by administrators, so the tester could not redirect its execution
+- **A service with an unquoted path proves service hijacking** — killed by: the service started its real binary by a quoted absolute path and no planted program was executed, so the unquoted path was not exploitable
+- **Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.** — killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+- **Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.** — killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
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
+- CWE: CWE-269
+- OWASP: A04:2021
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
