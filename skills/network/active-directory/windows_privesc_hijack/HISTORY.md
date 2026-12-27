# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 25 (supported 25), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 113 diff lines
- items: 25 (supported 25), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -2,7 +2,7 @@
 id: "windows_privesc_hijack-hunting"
 name: "Windows Privilege Escalation via Load-Path Hijacking"
 class_id: "windows_privesc_hijack"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Windows Privilege Escalation via Load-Path Hijacking in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -154,3 +154,101 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/windows_privesc_hijack/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_hijack`
+
+
+## Purpose & Scope
+
+Hunting skill for **Windows Privilege Escalation via Load-Path Hijacking** (class `windows_privesc_hijack`, surface `ad`, CWE CWE-427, OWASP A08:2021). Scope: detect and validate this weakness class against in-scope targets only. 25 curated items (25 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A privileged process loading a DLL from a user-writable directory is the signal of hijack exposure, because the loader trusted a location the attacker controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every DLL loaded by privileged processes comes from protected system locations; then no writable load path exists and the signal does not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+
+
+## Prerequisites & Inputs
+
+- A writable directory proves nothing until a privileged process is shown to search it, because an unsearched directory is never consulted by the loader.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged process's search order excludes the writable directory; then the directory is not a hijack path and the claim must be withdrawn.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+- For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The target is a packaged application using redirection or API sets, so the system PATH is never reached.
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A COM hijacking technique verifies load path abuse by comparing the COM object registry load path against a baseline writable directory entry.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a registered COM object from a hijackable load path.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- A phantom DLL technique verifies binary planting by comparing a missing DLL load response against a baseline where the DLL already exists in the application directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a missing DLL from a phantom DLL that can be planted.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.
+  - Sources: <https://datafield.dev/ethical-hacking/part-03/chapter-16/> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
+- Adversaries split loader functions across multiple DLLs to hinder analysis, because each DLL alone contains only part of the payload chain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the process loads only a single legitimate DLL with no secondary loads; then there is no split chain to analyse.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+- DLL search order hijacking executes attacker code by planting a trojan DLL in a directory the loader checks before the legitimate library's location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no privileged process searches a writable directory, or the legitimate library is found in an earlier location; then the planted DLL is never loaded and no hijack occurs.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+- Windows resolves DLLs in a fixed search order, so a writable directory earlier in the order can be abused to hijack a privileged process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** All directories in the search order are non-writable by the attacker, or DLL Safe Search / KnownDLLs prevents the hijack.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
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
+- A hijack validation plants a probe library and verifies the privileged service executes it, because only execution proves the search order reaches the writable location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service starts without loading the planted library or the probe never executes; then the validation fails and no hijack is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A writable directory in the PATH proves DLL hijacking** — killed by: no privileged process loaded from the directory and the search order did not include it, so no hijacking path existed
+- **A service with a writable binary path proves service hijacking** — killed by: the service ran a different binary by absolute path and never executed the writable file, so the writable file was not a hijack path
+- **Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.** — killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+- **Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.** — killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+- **A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.** — killed by: Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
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
+- CWE: CWE-427
+- OWASP: A08:2021
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
