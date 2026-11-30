# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-03 02:41 — 1 diff lines
- items: 6 (supported 6), FP rules 0, chains 0, state researching
- still missing: methodology, items, fp_rules, chain

```diff
(initial generation, 2026-10-03)
```

## 2026-10-03 05:00 — 29 diff lines
- items: 8 (supported 8), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 6 items, 6 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: methodology, items, fp_rules, chain
+> evidence: 8 items, 8 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
 
@@ -34,6 +34,15 @@
   - **Disproof:** The services cannot be started by a non-privileged caller, or starting them exposes no new listeners.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 
+## False-positive rules (when to reject it)
+
+- Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+- Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+
 ## Variants
 
 - The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.
```

## 2026-10-04 00:38 — 21 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 8 items, 8 supported, 2 FP rules, 1 chains
+> evidence: 9 items, 9 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -18,6 +18,9 @@
 
 ## Techniques (what to change)
 
+- Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2017-9362) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
+  - Sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-9362>
 - Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.
   - **Disproof:** The target service has no trigger registered, or the condition cannot be satisfied from the attacker's context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
```

## 2026-10-04 00:43 — 72 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -18,39 +18,54 @@
 
 ## Techniques (what to change)
 
-- Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.
+- Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The pipe server never impersonates its client, or no privileged client can reach the pipe.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2017-9362) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-9362>
-- Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.
+- Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.  _(merged 1 duplicate row(s))_
   - **Disproof:** The target service has no trigger registered, or the condition cannot be satisfied from the attacker's context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
-- The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.
+- Starting dormant built-in services such as RemoteRegistry, WebClient/WebDAV or EFS creates new RPC and named-pipe listeners, so a mere service-start primitive chains into further attack surface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The services cannot be started by a non-privileged caller, or starting them exposes no new listeners.
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.  _(merged 1 duplicate row(s))_
   - **Disproof:** SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
-- Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.
-  - **Disproof:** The pipe server never impersonates its client, or no privileged client can reach the pipe.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
-- Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.
-  - **Disproof:** The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
-- Starting dormant built-in services such as RemoteRegistry, WebClient/WebDAV or EFS creates new RPC and named-pipe listeners, so a mere service-start primitive chains into further attack surface.
-  - **Disproof:** The services cannot be started by a non-privileged caller, or starting them exposes no new listeners.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 
 ## False-positive rules (when to reject it)
 
-- Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
-- Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
 
 ## Variants
 
-- The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.
+- The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.  _(merged 1 duplicate row(s))_
   - **Disproof:** The named pipe is absent or ACLs prevent a non-privileged caller from reaching the session enumeration and token APIs.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md>
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/windows_privesc_service/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_service`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -69,6 +69,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/windows_privesc_service/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_service`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 23:02 — 28 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,14 +10,23 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 9 items, 9 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
 
 
 ## Techniques (what to change)
 
+- A service object whose DACL grants a non-administrator SERVICE_CHANGE_CONFIG lets that user call ChangeServiceConfig and rewrite the service binary path the Service Control Manager runs, so the next start of that service executes attacker-chosen code as the service account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when `sc sdshow <service>` shows no non-administrator ACE carrying SERVICE_CHANGE_CONFIG or WRITE_DAC, or when the SCM refuses or resets the rewritten binpath: the reconfigured command must actually be the one launched under the service account, and a service that is disabled and cannot be started demonstrates no execution.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
+- A service registry key where a non-administrator holds only KEY_CREATE_SUB_KEY cannot have its existing values edited, but creating the legacy Performance subkey with Library, Open, Collect and Close names makes the next privileged performance counter consumer load an attacker-chosen DLL inside its own process, so subkey-only write access becomes privilege escalation as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service key grants the caller no subkey-create right, when a `Disable Performance Counters` value already exists on that key, or when the only consumer reachable is a process the attacker already controls (perfmon run as the attacker) - the DLL has to load inside a process that is already SYSTEM for the escalation to hold.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/perfctrs/about-performance-counters> · <https://learn.microsoft.com/en-us/windows/win32/perfctrs/creating-the-applications-performance-key> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md>
+- An endpoint agent's SYSTEM service that accepts the update server address over an unauthenticated localhost IPC channel and installs whatever MSI that server returns lets a local user redirect the service's update source, so the SYSTEM service's own installer runs attacker code as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the agent pins its update endpoint to a fixed allow-list that refuses the rogue host, when it validates the returned package against a vendor certificate chain rather than any publicly-signed certificate, or when the IPC command needs an administrator-authenticated token: without both the redirect and the attacker-signed MSI install succeeding, the service never runs attacker code.
+  - Sources: <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-0309> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md>
 - Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.  _(merged 1 duplicate row(s))_
   - **Disproof:** The pipe server never impersonates its client, or no privileged client can reach the pipe.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
```

## 2026-10-28 10:06 — 20 diff lines
- items: 12 (supported 11), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 11 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -33,7 +33,7 @@
 - Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.  _(merged 1 duplicate row(s))_
   - **Disproof:** The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
-- Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_
+- Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2017-9362) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
   - Sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-9362>
 - Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.  _(merged 1 duplicate row(s))_
```

## 2026-10-28 14:45 — 24 diff lines
- items: 13 (supported 12), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 12 items, 11 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 12 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -45,6 +45,12 @@
 - The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.  _(merged 1 duplicate row(s))_
   - **Disproof:** SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+
+## Tests
+
+- SERVICE_CHANGE_CONFIG is the service access right that permits rewriting the binary path the Service Control Manager runs; a service DACL finding needs a non-administrator principal holding that right, not merely start or stop permission.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when the non-administrator principal has only start or stop rights, when SERVICE_CHANGE_CONFIG is absent from the effective DACL, or when ChangeServiceConfig is denied despite the apparent permission.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-28 14:45 — 21 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 13 items, 12 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -33,9 +33,6 @@
 - Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.  _(merged 1 duplicate row(s))_
   - **Disproof:** The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
-- Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2017-9362) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.
-  - Sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-9362>
 - Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.  _(merged 1 duplicate row(s))_
   - **Disproof:** The target service has no trigger registered, or the condition cannot be satisfied from the attacker's context.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
```

## 2026-10-31 06:41 — 29 diff lines
- items: 12 (supported 10), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 10 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -18,7 +18,7 @@
 
 ## Techniques (what to change)
 
-- A service object whose DACL grants a non-administrator SERVICE_CHANGE_CONFIG lets that user call ChangeServiceConfig and rewrite the service binary path the Service Control Manager runs, so the next start of that service executes attacker-chosen code as the service account.  _(merged 1 duplicate row(s))_
+- A service object whose DACL grants a non-administrator SERVICE_CHANGE_CONFIG lets that user call ChangeServiceConfig and rewrite the service binary path the Service Control Manager runs, so the next start of that service executes attacker-chosen code as the service account.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when `sc sdshow <service>` shows no non-administrator ACE carrying SERVICE_CHANGE_CONFIG or WRITE_DAC, or when the SCM refuses or resets the rewritten binpath: the reconfigured command must actually be the one launched under the service account, and a service that is disabled and cannot be started demonstrates no execution.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
 - A service registry key where a non-administrator holds only KEY_CREATE_SUB_KEY cannot have its existing values edited, but creating the legacy Performance subkey with Library, Open, Collect and Close names makes the next privileged performance counter consumer load an attacker-chosen DLL inside its own process, so subkey-only write access becomes privilege escalation as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
@@ -45,7 +45,7 @@
 
 ## Tests
 
-- SERVICE_CHANGE_CONFIG is the service access right that permits rewriting the binary path the Service Control Manager runs; a service DACL finding needs a non-administrator principal holding that right, not merely start or stop permission.  _(merged 1 duplicate row(s))_
+- SERVICE_CHANGE_CONFIG is the service access right that permits rewriting the binary path the Service Control Manager runs; a service DACL finding needs a non-administrator principal holding that right, not merely start or stop permission.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The finding fails when the non-administrator principal has only start or stop rights, when SERVICE_CHANGE_CONFIG is absent from the effective DACL, or when ChangeServiceConfig is denied despite the apparent permission.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
 
```

## 2026-10-31 12:37 — 47 diff lines
- items: 12 (supported 10), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -29,19 +29,19 @@
   - Sources: <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-0309> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md>
 - Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.  _(merged 1 duplicate row(s))_
   - **Disproof:** The pipe server never impersonates its client, or no privileged client can reach the pipe.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
 - Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.  _(merged 1 duplicate row(s))_
   - **Disproof:** The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
 - Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.  _(merged 1 duplicate row(s))_
   - **Disproof:** The target service has no trigger registered, or the condition cannot be satisfied from the attacker's context.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 - Starting dormant built-in services such as RemoteRegistry, WebClient/WebDAV or EFS creates new RPC and named-pipe listeners, so a mere service-start primitive chains into further attack surface.  _(merged 1 duplicate row(s))_
   - **Disproof:** The services cannot be started by a non-privileged caller, or starting them exposes no new listeners.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 - The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.  _(merged 1 duplicate row(s))_
   - **Disproof:** SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
 
 ## Tests
 
@@ -53,16 +53,16 @@
 
 - Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
 - Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
 
 ## Variants
 
 - The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.  _(merged 1 duplicate row(s))_
   - **Disproof:** The named pipe is absent or ACLs prevent a non-privileged caller from reaching the session enumeration and token APIs.
-  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://man7.org/linux/man-pages/man2/execve.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md>
 
 
 ## Hunt procedure
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 10), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -80,7 +80,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/windows_privesc_service/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_service`
+Full class document: `skills/network/active-directory/windows_privesc_service/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_service`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 10), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -5,7 +5,8 @@
 
 # Windows Privilege Escalation via Service and Named-Pipe Abuse — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 24 diff lines
- items: 13 (supported 11), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 12 items, 10 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 11 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -40,6 +40,12 @@
 - The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.  _(merged 1 duplicate row(s))_
   - **Disproof:** SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+
+## Tests
+
+- A service abuse test verifies writable service binary access by comparing SCM service access rights against the baseline for the service control manager.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable service binary from a writable one that grants code execution as SYSTEM.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 00:46 — 27 diff lines
- items: 13 (supported 11), FP rules 4, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 13 items, 11 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -62,6 +62,15 @@
   - **Disproof:** The named pipe is absent or ACLs prevent a non-privileged caller from reaching the session enumeration and token APIs.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md>
 
+## Rejected before you report
+
+- **A service running as SYSTEM proves privilege escalation**
+  - Killed by: the service binary and configuration were writable only by administrators, so the tester could not redirect its execution
+  - Rule: a SYSTEM service is not escalation until its execution can be redirected; check write permissions on the binary and configuration
+- **A service with an unquoted path proves service hijacking**
+  - Killed by: the service started its real binary by a quoted absolute path and no planted program was executed, so the unquoted path was not exploitable
+  - Rule: an unquoted path is not hijacking until a planted program is actually executed by the service; test the startup behaviour
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:50 — 62 diff lines
- items: 19 (supported 17), FP rules 4, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 13 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 19 items, 17 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -19,6 +19,9 @@
 
 ## Techniques (what to change)
 
+- A Windows service can start automatically at system boot and run with no user logged on, so a service created by an administrator executes under SYSTEM at every boot regardless of who is authenticated.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no marker file is written after the reboot and the boot process list matches the baseline, so the installed service does not execute at boot The distinguishing check is the marker file written after reboot versus the boot process list without the test service installed If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
 - A service registry key where a non-administrator holds only KEY_CREATE_SUB_KEY cannot have its existing values edited, but creating the legacy Performance subkey with Library, Open, Collect and Close names makes the next privileged performance counter consumer load an attacker-chosen DLL inside its own process, so subkey-only write access becomes privilege escalation as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the service key grants the caller no subkey-create right, when a `Disable Performance Counters` value already exists on that key, or when the only consumer reachable is a process the attacker already controls (perfmon run as the attacker) - the DLL has to load inside a process that is already SYSTEM for the escalation to hold.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/perfctrs/about-performance-counters> · <https://learn.microsoft.com/en-us/windows/win32/perfctrs/creating-the-applications-performance-key> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md>
@@ -40,12 +43,24 @@
 - The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.  _(merged 1 duplicate row(s))_
   - **Disproof:** SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- The service binary path (ImagePath) in the registry decides which executable the service control manager launches, so a registry write to a service key is equivalent to control over the service binary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service configuration is unchanged after the modification attempt and matches the no-write-access control, so registry access does not control the executable path The distinguishing check is the service registry configuration after the modification versus the configuration of the no-write-access control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
 
 ## Tests
 
+- A service abuse test is proven when a benign service created with administrator privileges executes its marker action as SYSTEM, while the identical binary run interactively executes as the creating user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service marker action runs as the creating user and the identity matches the interactive baseline, so the service does not execute under a higher privilege The distinguishing check is the identity of the marker action started through the service control manager versus the identity of the same binary run interactively If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
 - A service abuse test verifies writable service binary access by comparing SCM service access rights against the baseline for the service control manager.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable service binary from a writable one that grants code execution as SYSTEM.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+
+## Validation bar (how to prove it)
+
+- Replacing a Windows service ImagePath registry value with a new binary persists malicious execution across reboot, because the service control manager launches the new binary every time the service starts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no marker file appears after the reboot and the service registry value is unchanged from the baseline, so the ImagePath replacement did not persist execution The distinguishing check is the marker file after reboot versus the unchanged service registry value in the control baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
 
 ## False-positive rules (when to reject it)
 
@@ -58,9 +73,15 @@
 
 ## Variants
 
+- Service permissions set through the Service Descriptor Definition Language can hide a Windows service from standard enumeration tools such as Get-Service and sc query, so a clean enumeration list does not prove no service exists.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the marker service appears in the standard enumeration listing and matches the registry query control, so the permission restriction does not hide the service The distinguishing check is the standard enumeration listing for the hidden service versus the direct registry query result for the same service key If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
 - The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.  _(merged 1 duplicate row(s))_
   - **Disproof:** The named pipe is absent or ACLs prevent a non-privileged caller from reaching the session enumeration and token APIs.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md>
+- Using services to install and execute malicious drivers is a distinct sub-form of service abuse, because the payload runs in kernel mode instead of as a user-mode SYSTEM process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no new driver loads and the driver list matches the baseline exactly, so the service path did not execute the driver binary The distinguishing check is the loaded driver list after the service registration versus the loaded driver list with a user-mode service as the control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
 
 ## Rejected before you report
 
```

## 2026-11-04 04:37 — 56 diff lines
- items: 24 (supported 22), FP rules 6, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 19 items, 17 supported, 4 FP rules, 1 chains
+> evidence: 24 items, 22 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -55,9 +55,18 @@
 - A service abuse test verifies writable service binary access by comparing SCM service access rights against the baseline for the service control manager.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable service binary from a writable one that grants code execution as SYSTEM.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- A service trigger that starts a service when a condition occurs lets a low-privilege caller start the service without SERVICE_START, because the Service Control Manager fires the trigger on the condition.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when causing the trigger condition does not change the service state for a caller with no start rights, so the trigger did not start the service. The distinguishing check is the service state after the trigger condition versus the baseline with no condition.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- Named pipe client impersonation lets a pipe server adopt the client security context and spawn a process as the connecting SYSTEM service, because the server calls ImpersonateNamedPipeClient and duplicates the token.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a privileged client connection does not produce a process running as that client and the spawned identity matches the low-privilege baseline, so impersonation did not occur. The distinguishing check is the spawned process identity for the privileged client versus the low-privilege control.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
 
 ## Validation bar (how to prove it)
 
+- A service control manager lock that requires LockServiceDatabase proves database control when a caller can hold the lock, because only a holder can serialize service database changes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when acquiring the lock does not change the lock status or block concurrent changes, so the caller does not control the database. The distinguishing check is the concurrent change result while the lock is held versus the baseline unheld state.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 - Replacing a Windows service ImagePath registry value with a new binary persists malicious execution across reboot, because the service control manager launches the new binary every time the service starts.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when no marker file appears after the reboot and the service registry value is unchanged from the baseline, so the ImagePath replacement did not persist execution The distinguishing check is the marker file after reboot versus the unchanged service registry value in the control baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
@@ -73,6 +82,12 @@
 
 ## Variants
 
+- A named pipe trigger variant starts the service when a client attempts to connect to the pipe, because the Service Control Manager auto-starts the service before the client can connect.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a client connection to the named pipe does not start the service and the state matches the baseline with no connection, so the pipe trigger did not fire. The distinguishing check is the service state after the pipe connection versus the baseline.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- An RPC endpoint trigger variant starts the service when the Endpoint Mapper is queried for its interface, because the Service Control Manager starts the service so it can register its endpoint.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when querying the Endpoint Mapper for the service interface does not start the service and no endpoint is registered, so the trigger did not fire. The distinguishing check is the service state after the interface query versus the baseline.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
 - Service permissions set through the Service Descriptor Definition Language can hide a Windows service from standard enumeration tools such as Get-Service and sc query, so a clean enumeration list does not prove no service exists.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the marker service appears in the standard enumeration listing and matches the registry query control, so the permission restriction does not hide the service The distinguishing check is the standard enumeration listing for the hidden service versus the direct registry query result for the same service key If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
@@ -91,6 +106,12 @@
 - **A service with an unquoted path proves service hijacking**
   - Killed by: the service started its real binary by a quoted absolute path and no planted program was executed, so the unquoted path was not exploitable
   - Rule: an unquoted path is not hijacking until a planted program is actually executed by the service; test the startup behaviour
+- **Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**
+  - Killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Rule: Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- **Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**
+  - Killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Rule: Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
 
 
 ## Hunt procedure
```

## 2026-11-04 05:19 — 21 diff lines
- items: 25 (supported 23), FP rules 6, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 24 items, 22 supported, 6 FP rules, 1 chains
+> evidence: 25 items, 23 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -88,6 +88,9 @@
 - An RPC endpoint trigger variant starts the service when the Endpoint Mapper is queried for its interface, because the Service Control Manager starts the service so it can register its endpoint.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when querying the Endpoint Mapper for the service interface does not start the service and no endpoint is registered, so the trigger did not fire. The distinguishing check is the service state after the interface query versus the baseline.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
+- An unquoted service path variant escalates privileges when Windows launches an executable placed in a higher-level directory, because the unquoted path makes Windows search parent folders first.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the planted executable is not launched and the result matches the quoted baseline, so the path was not exploited. The distinguishing check is the planted launch result versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1574/010/> · <https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/privilege_escalation_unquoted_service_path>
 - Service permissions set through the Service Descriptor Definition Language can hide a Windows service from standard enumeration tools such as Get-Service and sc query, so a clean enumeration list does not prove no service exists.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the marker service appears in the standard enumeration listing and matches the registry query control, so the permission restriction does not hide the service The distinguishing check is the standard enumeration listing for the hidden service versus the direct registry query result for the same service key If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
```

## 2026-11-05 10:22 — 31 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 25 items, 23 supported, 6 FP rules, 1 chains
+> evidence: 25 items, 25 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -22,6 +22,9 @@
 - A Windows service can start automatically at system boot and run with no user logged on, so a service created by an administrator executes under SYSTEM at every boot regardless of who is authenticated.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when no marker file is written after the reboot and the boot process list matches the baseline, so the installed service does not execute at boot The distinguishing check is the marker file written after reboot versus the boot process list without the test service installed If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1543/003/> · <https://learn.microsoft.com/en-us/windows/win32/services/services>
+- A service object whose DACL grants a non-administrator SERVICE_CHANGE_CONFIG lets that user call ChangeServiceConfig and rewrite the service binary path the Service Control Manager runs, so the next start of that service executes attacker-chosen code as the service account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when `sc sdshow <service>` shows no non-administrator ACE carrying SERVICE_CHANGE_CONFIG or WRITE_DAC, or when the SCM refuses or resets the rewritten binpath: the reconfigured command must actually be the one launched under the service account, and a service that is disabled and cannot be started demonstrates no execution.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
 - A service registry key where a non-administrator holds only KEY_CREATE_SUB_KEY cannot have its existing values edited, but creating the legacy Performance subkey with Library, Open, Collect and Close names makes the next privileged performance counter consumer load an attacker-chosen DLL inside its own process, so subkey-only write access becomes privilege escalation as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the service key grants the caller no subkey-create right, when a `Disable Performance Counters` value already exists on that key, or when the only consumer reachable is a process the attacker already controls (perfmon run as the attacker) - the DLL has to load inside a process that is already SYSTEM for the escalation to hold.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/perfctrs/about-performance-counters> · <https://learn.microsoft.com/en-us/windows/win32/perfctrs/creating-the-applications-performance-key> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md>
@@ -61,6 +64,9 @@
 - Named pipe client impersonation lets a pipe server adopt the client security context and spawn a process as the connecting SYSTEM service, because the server calls ImpersonateNamedPipeClient and duplicates the token.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a privileged client connection does not produce a process running as that client and the spawned identity matches the low-privilege baseline, so impersonation did not occur. The distinguishing check is the spawned process identity for the privileged client versus the low-privilege control.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
+- SERVICE_CHANGE_CONFIG is the service access right that permits rewriting the binary path the Service Control Manager runs; a service DACL finding needs a non-administrator principal holding that right, not merely start or stop permission.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when the non-administrator principal has only start or stop rights, when SERVICE_CHANGE_CONFIG is absent from the effective DACL, or when ChangeServiceConfig is denied despite the apparent permission.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
 
 ## Validation bar (how to prove it)
 
```

## 2026-11-05 15:22 — 21 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP A04:2021
-> evidence: 25 items, 25 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.
@@ -31,6 +31,9 @@
 - An endpoint agent's SYSTEM service that accepts the update server address over an unauthenticated localhost IPC channel and installs whatever MSI that server returns lets a local user redirect the service's update source, so the SYSTEM service's own installer runs attacker code as NT AUTHORITY\SYSTEM.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the agent pins its update endpoint to a fixed allow-list that refuses the rogue host, when it validates the returned package against a vendor certificate chain rather than any publicly-signed certificate, or when the IPC command needs an administrator-authenticated token: without both the redirect and the attacker-signed MSI install succeeding, the service never runs attacker code.
   - Sources: <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-0309> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md>
+- An unquoted service path containing spaces lets an attacker place a malicious executable at an earlier search location to gain SYSTEM privileges.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The service path is fully quoted, or no writable directory exists in the resolution chain.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
 - Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.  _(merged 1 duplicate row(s))_
   - **Disproof:** The pipe server never impersonates its client, or no privileged client can reach the pipe.
   - Sources: <https://cwe.mitre.org/data/definitions/269.html> · <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 26 (supported 26), FP rules 6, chains 1, state mature

```diff
--- windows_privesc_service@current
+++ windows_privesc_service@new
@@ -1,6 +1,8 @@
 ---
 name: windows_privesc_service-hunting
 description: Use when hunting Windows Privilege Escalation via Service and Named-Pipe Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
