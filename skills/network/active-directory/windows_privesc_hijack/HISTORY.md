# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-03 02:41 — 1 diff lines
- items: 3 (supported 3), FP rules 0, chains 0, state researching
- still missing: methodology, items, supported_items, fp_rules, chain

```diff
(initial generation, 2026-10-03)
```

## 2026-10-03 05:00 — 28 diff lines
- items: 5 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 3 items, 3 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: methodology, items, supported_items, fp_rules, chain
+> evidence: 5 items, 5 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
 
@@ -31,5 +31,14 @@
   - **Disproof:** No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 
+## False-positive rules (when to reject it)
+
+- Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html>
+- Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html>
+
 ---
 Full class document: `domains/network/active-directory/windows_privesc_hijack/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_hijack`
```

## 2026-10-04 00:43 — 50 diff lines
- items: 5 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -18,27 +18,42 @@
 
 ## Prerequisites (do not start without these)
 
-- For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.
+- For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.  _(merged 1 duplicate row(s))_
   - **Disproof:** The target is a packaged application using redirection or API sets, so the system PATH is never reached.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
-- The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.
+- The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.  _(merged 1 duplicate row(s))_
   - **Disproof:** The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 
 ## Tests
 
-- Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.
+- Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.  _(merged 1 duplicate row(s))_
   - **Disproof:** No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 
 ## False-positive rules (when to reject it)
 
-- Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html>
-- Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html>
 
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
 Full class document: `domains/network/active-directory/windows_privesc_hijack/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_hijack`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 5 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -43,10 +43,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Look for a writable directory on the executable search order, then confirm the target binary is actually started that way.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 5 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -54,6 +54,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/windows_privesc_hijack/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_hijack`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-29 14:37 — 30 diff lines
- items: 8 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 5 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 8 items, 7 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -24,6 +24,18 @@
 - The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.  _(merged 1 duplicate row(s))_
   - **Disproof:** The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+
+## Techniques (what to change)
+
+- A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.
+  - Sources: <https://datafield.dev/ethical-hacking/part-03/chapter-16/> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
+- An unquoted service path containing spaces lets an attacker place a malicious executable at an earlier search location to gain SYSTEM privileges.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** The service path is fully quoted, or no writable directory exists in the resolution chain.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
+- Windows resolves DLLs in a fixed search order, so a writable directory earlier in the order can be abused to hijack a privileged process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** All directories in the search order are non-writable by the attacker, or DLL Safe Search / KnownDLLs prevents the hijack.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
 
 ## Tests
 
```

## 2026-10-31 12:37 — 35 diff lines
- items: 8 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -20,10 +20,10 @@
 
 - For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.  _(merged 1 duplicate row(s))_
   - **Disproof:** The target is a packaged application using redirection or API sets, so the system PATH is never reached.
-  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 - The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.  _(merged 1 duplicate row(s))_
   - **Disproof:** The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
-  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 
 ## Techniques (what to change)
 
@@ -41,16 +41,16 @@
 
 - Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.  _(merged 1 duplicate row(s))_
   - **Disproof:** No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
-  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 
 ## False-positive rules (when to reject it)
 
 - Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html>
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 - Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://man7.org/linux/man-pages/man8/ld.so.8.html>
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 
 
 ## Hunt procedure
```

## 2026-11-02 23:13 — 11 diff lines
- items: 8 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -65,7 +65,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/windows_privesc_hijack/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_hijack`
+Full class document: `skills/network/active-directory/windows_privesc_hijack/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id windows_privesc_hijack`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 8 (supported 7), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -5,7 +5,8 @@
 
 # Windows Privilege Escalation via Load-Path Hijacking — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 39 diff lines
- items: 12 (supported 11), FP rules 2, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 8 items, 7 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 12 items, 11 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
 
@@ -28,6 +28,12 @@
 
 ## Techniques (what to change)
 
+- A COM hijacking technique verifies load path abuse by comparing the COM object registry load path against a baseline writable directory entry.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a registered COM object from a hijackable load path.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- A phantom DLL technique verifies binary planting by comparing a missing DLL load response against a baseline where the DLL already exists in the application directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a missing DLL from a phantom DLL that can be planted.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 - A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.  _(merged 1 duplicate row(s))_
   - **Disproof:** The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.
   - Sources: <https://datafield.dev/ethical-hacking/part-03/chapter-16/> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
@@ -37,6 +43,12 @@
 
 ## Tests
 
+- A DLL hijacking test verifies search order abuse by comparing the DLL load path against a baseline where the system directory is not writable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a DLL search order that exists from one that actually loads from a writable path.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 - Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.  _(merged 1 duplicate row(s))_
   - **Disproof:** No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
```

## 2026-11-04 00:46 — 27 diff lines
- items: 12 (supported 11), FP rules 4, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 12 items, 11 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -62,6 +62,15 @@
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 
+## Rejected before you report
+
+- **A writable directory in the PATH proves DLL hijacking**
+  - Killed by: no privileged process loaded from the directory and the search order did not include it, so no hijacking path existed
+  - Rule: a writable directory is not hijacking until a privileged process actually searches it; trace the privileged process's search order
+- **A service with a writable binary path proves service hijacking**
+  - Killed by: the service ran a different binary by absolute path and never executed the writable file, so the writable file was not a hijack path
+  - Rule: a writable file near a service is not hijacking; require the service to actually execute the writable path
+
 
 ## Hunt procedure
 
```

## 2026-11-04 01:56 — 86 diff lines
- items: 20 (supported 19), FP rules 5, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 12 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 20 items, 19 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -19,12 +19,21 @@
 
 ## Prerequisites (do not start without these)
 
+- A writable directory proves nothing until a privileged process is shown to search it, because an unsearched directory is never consulted by the loader.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged process's search order excludes the writable directory; then the directory is not a hijack path and the claim must be withdrawn.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 - For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.  _(merged 1 duplicate row(s))_
   - **Disproof:** The target is a packaged application using redirection or API sets, so the system PATH is never reached.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 - The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.  _(merged 1 duplicate row(s))_
   - **Disproof:** The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+
+## Recon signals (where to look)
+
+- A privileged process loading a DLL from a user-writable directory is the signal of hijack exposure, because the loader trusted a location the attacker controls.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every DLL loaded by privileged processes comes from protected system locations; then no writable load path exists and the signal does not fire.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 
 ## Techniques (what to change)
 
@@ -37,6 +46,12 @@
 - A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.  _(merged 1 duplicate row(s))_
   - **Disproof:** The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.
   - Sources: <https://datafield.dev/ethical-hacking/part-03/chapter-16/> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
+- Adversaries split loader functions across multiple DLLs to hinder analysis, because each DLL alone contains only part of the payload chain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the process loads only a single legitimate DLL with no secondary loads; then there is no split chain to analyse.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+- DLL search order hijacking executes attacker code by planting a trojan DLL in a directory the loader checks before the legitimate library's location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no privileged process searches a writable directory, or the legitimate library is found in an earlier location; then the planted DLL is never loaded and no hijack occurs.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 - Windows resolves DLLs in a fixed search order, so a writable directory earlier in the order can be abused to hijack a privileged process.  _(merged 1 duplicate row(s))_
   - **Disproof:** All directories in the search order are non-writable by the attacker, or DLL Safe Search / KnownDLLs prevents the hijack.
   - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
@@ -46,6 +61,9 @@
 - A DLL hijacking test verifies search order abuse by comparing the DLL load path against a baseline where the system directory is not writable.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a DLL search order that exists from one that actually loads from a writable path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- A hijack test compares a privileged process's library search against a process that does not use the writable directory, because only the privileged search reaching the writable location proves hijackability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged process never searches the writable directory or loads the legitimate library; then no hijack path exists for that process.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 - A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
@@ -53,14 +71,29 @@
   - **Disproof:** No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
 
+## Validation bar (how to prove it)
+
+- A hijack validation plants a probe library and verifies the privileged service executes it, because only execution proves the search order reaches the writable location.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service starts without loading the planted library or the probe never executes; then the validation fails and no hijack is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
+
 ## False-positive rules (when to reject it)
 
+- A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 - Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 - Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
+
+## Variants
+
+- The sideloading variant hijacks a legitimate application that loads a DLL from its own directory, because planting the DLL beside the application makes the application execute the payload.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the application loads the DLL from a protected system location or the planted library is ignored; then sideloading does not execute the payload.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 
 ## Rejected before you report
 
```

## 2026-11-04 03:40 — 47 diff lines
- items: 21 (supported 19), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 20 items, 19 supported, 5 FP rules, 1 chains
+> evidence: 21 items, 19 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -61,9 +61,6 @@
 - A DLL hijacking test verifies search order abuse by comparing the DLL load path against a baseline where the system directory is not writable.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a DLL search order that exists from one that actually loads from a writable path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
-- A hijack test compares a privileged process's library search against a process that does not use the writable directory, because only the privileged search reaching the writable location proves hijackability.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the privileged process never searches the writable directory or loads the legitimate library; then no hijack path exists for that process.
-  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 - A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
@@ -91,6 +88,9 @@
 
 ## Variants
 
+- DLL hijacking is a Windows privilege escalation variant where a privileged program loads a DLL from a writable directory that an attacker can plant.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the privileged program loads the DLL only from system directories and a planted DLL in the writable directory is ignored.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
 - The sideloading variant hijacks a legitimate application that loads a DLL from its own directory, because planting the DLL beside the application makes the application execute the payload.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the application loads the DLL from a protected system location or the planted library is ignored; then sideloading does not execute the payload.
   - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
@@ -103,6 +103,15 @@
 - **A service with a writable binary path proves service hijacking**
   - Killed by: the service ran a different binary by absolute path and never executed the writable file, so the writable file was not a hijack path
   - Rule: a writable file near a service is not hijacking; require the service to actually execute the writable path
+- **Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**
+  - Killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Rule: Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- **Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**
+  - Killed by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Rule: Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- **A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.**
+  - Killed by: Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
+  - Rule: A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.
 
 
 ## Hunt procedure
```

## 2026-11-04 04:44 — 37 diff lines
- items: 24 (supported 22), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 21 items, 19 supported, 8 FP rules, 1 chains
+> evidence: 24 items, 22 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -61,9 +61,15 @@
 - A DLL hijacking test verifies search order abuse by comparing the DLL load path against a baseline where the system directory is not writable.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a DLL search order that exists from one that actually loads from a writable path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- A Windows drive root or subdirectory with weak permissions that the product searches proves a hijacking path when a test file placed there is loaded by the application.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a resource in the drive root is never loaded and the application loads from its expected location, so the root is not on its search path. The distinguishing check is the loaded path with the root-placed resource versus the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 - A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
+- DLL sideloading that executes a malicious payload by side-loading a DLL alongside a victim application proves hijacking when the loader resolves the attacker library from a writable directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the victim application loads its library from the legitimate path and the planted library beside it is ignored, so sideloading did not occur. The distinguishing check is the loaded module path with the planted library versus the baseline without it.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 - Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.  _(merged 1 duplicate row(s))_
   - **Disproof:** No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
@@ -88,6 +94,9 @@
 
 ## Variants
 
+- A fixed search path with a location under unintended actor control creates a hijacking variant where an attacker plants a resource in that directory and the loader picks it up.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the product loads the legitimate resource and ignores a planted resource in the uncontrolled location, so the search path is not attacker-controlled. The distinguishing check is the loaded resource identity with the planted resource versus the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
 - DLL hijacking is a Windows privilege escalation variant where a privileged program loads a DLL from a writable directory that an attacker can plant.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the privileged program loads the DLL only from system directories and a planted DLL in the writable directory is ignored.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
```

## 2026-11-04 05:06 — 27 diff lines
- items: 26 (supported 24), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 24 items, 22 supported, 8 FP rules, 1 chains
+> evidence: 26 items, 24 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -94,9 +94,15 @@
 
 ## Variants
 
+- A DLL substitution variant replaces an existing valid DLL with a malicious DLL of the same name and location, because the search order finds the substituted file first.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the substituted DLL does not load and the result matches the original-DLL baseline, so substitution did not hijack execution. The distinguishing check is the substituted load versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 - A fixed search path with a location under unintended actor control creates a hijacking variant where an attacker plants a resource in that directory and the loader picks it up.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the product loads the legitimate resource and ignores a planted resource in the uncontrolled location, so the search path is not attacker-controlled. The distinguishing check is the loaded resource identity with the planted resource versus the baseline.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
+- A phantom DLL hijacking variant targets references to non-existent DLL files and plants a malicious DLL with the correct name, because the missing module location is searched at load time.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the planted DLL does not load and the application result matches the baseline with the legitimate DLL, so phantom hijacking did not occur. The distinguishing check is the planted-DLL load versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
 - DLL hijacking is a Windows privilege escalation variant where a privileged program loads a DLL from a writable directory that an attacker can plant.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the privileged program loads the DLL only from system directories and a planted DLL in the writable directory is ignored.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
```

## 2026-11-05 10:22 — 21 diff lines
- items: 26 (supported 25), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 26 items, 24 supported, 8 FP rules, 1 chains
+> evidence: 26 items, 25 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
@@ -64,6 +64,9 @@
 - A Windows drive root or subdirectory with weak permissions that the product searches proves a hijacking path when a test file placed there is loaded by the application.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a resource in the drive root is never loaded and the application loads from its expected location, so the root is not on its search path. The distinguishing check is the loaded path with the root-placed resource versus the baseline.
   - Sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
+- A hijack test compares a privileged process's library search against a process that does not use the writable directory, because only the privileged search reaching the writable location proves hijackability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the privileged process never searches the writable directory or loads the legitimate library; then no hijack path exists for that process.
+  - Sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
 - A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.
   - Sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
```

## 2026-11-05 15:22 — 11 diff lines
- items: 25 (supported 25), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-427 · OWASP A08:2021
-> evidence: 26 items, 25 supported, 8 FP rules, 1 chains
+> evidence: 25 items, 25 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.
```

## 2026-11-29 04:15 — 11 diff lines
- items: 25 (supported 25), FP rules 8, chains 1, state mature

```diff
--- windows_privesc_hijack@current
+++ windows_privesc_hijack@new
@@ -1,6 +1,8 @@
 ---
 name: windows_privesc_hijack-hunting
 description: Use when hunting Windows Privilege Escalation via Load-Path Hijacking in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
